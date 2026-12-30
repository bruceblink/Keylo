//! Measure bounded recurring renewal arrivals using persistent worker processes.

use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use anyhow::{ensure, Result};
use keylo::db;
use sqlx::PgPool;
use tokio::time::{sleep_until, Instant};
use uuid::Uuid;

use super::{
    renewal_issuer_process::TestRenewalCa,
    renewal_worker_batch::{
        create_runtime_role, observe_rescans, seed_additional_sources, verify_batch,
        wait_for_batch, wait_for_claim_contenders,
    },
    runtime_fixture, start_configured_worker, support, WorkerProcess,
};

const WAVES: usize = 9;
const SOURCES_PER_WAVE: usize = 4;
const ARRIVAL_INTERVAL: Duration = Duration::from_secs(15);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const WORKERS: [&str; 2] = ["batch-worker-a", "batch-worker-b"];

#[derive(Default)]
struct Measurements {
    samples: usize,
    peak_connections: i64,
    peak_lock_waiters: i64,
    peak_queued: i64,
    peak_running: i64,
}

impl Measurements {
    async fn sample(&mut self, pool: &PgPool, workers: [&mut WorkerProcess; 2]) -> Result<()> {
        for worker in workers {
            ensure!(
                worker.0.try_wait()?.is_none(),
                "renewal worker exited during load"
            );
        }
        let (connections, lock_waiters, queued, running): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT
                   (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
                   (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                     AND wait_event_type = 'Lock' AND application_name = ANY($1)),
                   (SELECT count(*) FROM scheduler_tasks
                     WHERE task_type = 'private-ca-certificate-renewal' AND status = 'queued'),
                   (SELECT count(*) FROM scheduler_tasks
                     WHERE task_type = 'private-ca-certificate-renewal' AND status = 'running')",
        )
        .bind(WORKERS.as_slice())
        .fetch_one(pool)
        .await?;
        self.samples += 1;
        self.peak_connections = self.peak_connections.max(connections);
        self.peak_lock_waiters = self.peak_lock_waiters.max(lock_waiters);
        self.peak_queued = self.peak_queued.max(queued);
        self.peak_running = self.peak_running.max(running);
        Ok(())
    }
}

async fn run_load(pool: &PgPool, database: &str, role: &str, password: &str) -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = runtime_fixture::generate_csr()?;
    let fixture = runtime_fixture::seed_fixture(pool, &csr, ca.root_sha256()).await?;
    let mut sources = vec![fixture.source_id.clone()];
    sources.extend(seed_additional_sources(pool, &fixture, 1..SOURCES_PER_WAVE).await?);
    create_runtime_role(pool, role, password).await?;
    let mut url = url::Url::parse(database)?;
    url.set_username(role)
        .map_err(|_| anyhow::anyhow!("runtime role"))?;
    url.set_password(Some(password))
        .map_err(|_| anyhow::anyhow!("runtime password"))?;
    let runtime = db::init_db_pool(url.as_str()).await?;
    let restricted: bool = sqlx::query_scalar(
        "SELECT NOT rolsuper AND NOT rolbypassrls AND current_user <> pg_get_userbyid(datdba)
         FROM pg_roles CROSS JOIN pg_database WHERE rolname = current_user AND datname = current_database()",
    )
    .fetch_one(&runtime)
    .await?;
    ensure!(restricted, "worker role must be restricted and non-owner");
    runtime.close().await;

    let mut first_url = url.clone();
    first_url
        .query_pairs_mut()
        .append_pair("application_name", WORKERS[0]);
    let mut second_url = url;
    second_url
        .query_pairs_mut()
        .append_pair("application_name", WORKERS[1]);
    let directory = runtime_fixture::TestDirectory::new()?;
    let policy = directory.0.join("policy.json");
    fs::write(&policy, serde_json::to_vec(&fixture.policy_json)?)?;
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o600))?;
    let (_source, socket) = runtime_fixture::start_source(&directory.0, &csr)?;
    let _issuer = ca.start(&fixture.policy, 0)?;

    let mut gate = pool.begin().await?;
    sqlx::query("LOCK TABLE scheduler_claims IN SHARE MODE")
        .execute(&mut *gate)
        .await?;
    let mut first = start_configured_worker(
        first_url.as_str(),
        &socket,
        &ca.socket_path(),
        &policy,
        WORKERS[0],
        2,
    )?;
    let mut second = start_configured_worker(
        second_url.as_str(),
        &socket,
        &ca.socket_path(),
        &policy,
        WORKERS[1],
        2,
    )?;
    wait_for_claim_contenders(pool).await?;
    gate.commit().await?;
    let started = Instant::now();
    let mut measurements = Measurements::default();
    let sample_count =
        ((WAVES - 1) as u64 * ARRIVAL_INTERVAL.as_secs()) / SAMPLE_INTERVAL.as_secs();
    for sample in 0..=sample_count {
        sleep_until(started + SAMPLE_INTERVAL * sample as u32).await;
        if sample > 0 && sample % (ARRIVAL_INTERVAL.as_secs() / SAMPLE_INTERVAL.as_secs()) == 0 {
            let begin = sources.len();
            sources.extend(
                seed_additional_sources(pool, &fixture, begin..begin + SOURCES_PER_WAVE).await?,
            );
        }
        measurements.sample(pool, [&mut first, &mut second]).await?;
    }
    ensure!(
        sources.len() == WAVES * SOURCES_PER_WAVE,
        "incorrect arrival count"
    );
    ensure!(
        started.elapsed() >= ARRIVAL_INTERVAL * (WAVES as u32 - 1),
        "arrival window ended early"
    );
    wait_for_batch(pool, &sources).await?;
    let completed_ms = started.elapsed().as_millis();
    let shares = verify_batch(pool, &sources, &ca).await?;
    observe_rescans(pool, &WORKERS).await?;
    ensure!(
        verify_batch(pool, &sources, &ca).await? == shares,
        "rescan changed renewal claims"
    );
    for worker in [&mut first, &mut second] {
        ensure!(
            worker.0.try_wait()?.is_none(),
            "renewal worker exited before shutdown"
        );
        worker.stop().await?;
    }
    println!(
        "T7_RENEWAL_LOAD waves={WAVES} sources={} interval_seconds={} completed_ms={completed_ms} workers={shares:?} samples={} peak_connections={} peak_worker_lock_waiters={} peak_queued={} peak_running={} rescan_rounds=2",
        sources.len(), ARRIVAL_INTERVAL.as_secs(), measurements.samples, measurements.peak_connections,
        measurements.peak_lock_waiters, measurements.peak_queued, measurements.peak_running
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn renewal_workers_handle_sustained_arrivals() -> Result<()> {
    let configured = url::Url::parse(&std::env::var("TEST_DATABASE_URL")?)?;
    ensure!(
        configured.scheme() == "postgres"
            && configured.host_str() == Some("127.0.0.1")
            && configured.port().is_some()
            && configured.username() == "keylo_renewal_batch"
            && configured.path() == "/keylo_renewal_batch"
            && configured.query().is_none()
            && configured.fragment().is_none(),
        "load acceptance requires the isolated loopback test database"
    );
    let (maintenance, database, pool) = support::fresh_database().await?;
    let role = format!("keylo_load_{}", Uuid::new_v4().simple());
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut url = url::Url::parse(&maintenance)?;
    url.set_path(&format!("/{database}"));
    let result = run_load(&pool, url.as_str(), &role, &password).await;
    pool.close().await;
    let drop_database = support::drop_database(&maintenance, &database).await;
    let admin = db::init_db_pool(&maintenance).await?;
    let drop_role = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(&admin)
    .await;
    admin.close().await;
    result?;
    drop_database?;
    drop_role?;
    Ok(())
}
