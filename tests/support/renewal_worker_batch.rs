//! Exercise two real renewal processes against a bounded batch and a real test CA.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    time::Duration,
};

use anyhow::{ensure, Result};
use chrono::Utc;
use keylo::{
    db,
    models::{CreateCertificateOrderParams, RecordCertificateParams},
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::time::{sleep, Instant};
use uuid::Uuid;

use super::{
    renewal_issuer_process::TestRenewalCa, runtime_fixture, start_configured_worker, support,
};

const BATCH_SIZE: usize = 6;

#[derive(sqlx::FromRow)]
struct RenewalResult {
    task_status: String,
    worker_id: String,
    claim_status: String,
    certificate_id: String,
    serial_number: String,
    original_status: String,
    task_attempts: i32,
    claim_attempt: i32,
}

async fn seed_sources(pool: &PgPool, fixture: &runtime_fixture::Fixture) -> Result<Vec<String>> {
    let mut sources = vec![fixture.source_id.clone()];
    sources.extend(seed_additional_sources(pool, fixture, 1..BATCH_SIZE).await?);
    Ok(sources)
}

/// Create additional due source certificates in the fixture's existing scope.
pub(super) async fn seed_additional_sources(
    pool: &PgPool,
    fixture: &runtime_fixture::Fixture,
    indexes: std::ops::Range<usize>,
) -> Result<Vec<String>> {
    let enrollment: String =
        sqlx::query_scalar("SELECT enrollment_id FROM certificate_orders WHERE id = $1")
            .bind(&fixture.order_id)
            .fetch_one(pool)
            .await?;
    let subject: String =
        sqlx::query_scalar("SELECT subject FROM issued_certificates WHERE id = $1")
            .bind(&fixture.source_id)
            .fetch_one(pool)
            .await?;
    let mut sources = Vec::new();
    let now = Utc::now().naive_utc();
    for index in indexes {
        let suffix = format!("renewal-batch-{index}");
        let digest = hex::encode(Sha256::digest(suffix.as_bytes()));
        let order = db::create_certificate_order(
            pool,
            CreateCertificateOrderParams {
                enrollment_id: &enrollment,
                request_digest: &digest,
                idempotency_key: &suffix,
            },
        )
        .await?;
        let certificate = db::record_issued_certificate(
            pool,
            RecordCertificateParams {
                order_id: &order.id,
                serial_number: &suffix,
                certificate_sha256: &digest,
                subject: &subject,
                not_before: now - chrono::Duration::hours(1),
                not_after: now + chrono::Duration::hours(1),
            },
        )
        .await?;
        sources.push(certificate.id);
    }
    Ok(sources)
}

pub(super) async fn wait_for_claim_contenders(pool: &PgPool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT pid) FROM pg_locks
             WHERE relation = 'scheduler_claims'::regclass
               AND mode = 'RowExclusiveLock' AND NOT granted",
        )
        .fetch_one(pool)
        .await?;
        if waiting >= 2 {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "both workers did not reach the claim"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_rescans(pool: &PgPool, workers: &[&str]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT activity.application_name)
             FROM pg_locks AS locks JOIN pg_stat_activity AS activity ON activity.pid = locks.pid
             WHERE locks.relation = 'issued_certificates'::regclass
               AND locks.mode = 'AccessShareLock' AND NOT locks.granted
               AND activity.application_name = ANY($1)
               AND (activity.query LIKE '%FROM issued_certificates AS cert%'
                 OR activity.query LIKE '%FROM scheduler_tasks task%')",
        )
        .bind(workers)
        .fetch_one(pool)
        .await?;
        if waiting == workers.len() as i64 {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "both workers did not rescan");
        sleep(Duration::from_millis(50)).await;
    }
}

pub(super) async fn observe_rescans(pool: &PgPool, workers: &[&str]) -> Result<()> {
    // Each exclusive lock holds both scans until their waiting queries are observed.
    // Acquiring the next lock requires the preceding scans to finish.
    for _ in 0..2 {
        let mut gate = pool.begin().await?;
        sqlx::query("LOCK TABLE issued_certificates IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *gate)
            .await?;
        wait_for_rescans(pool, workers).await?;
        gate.commit().await?;
    }
    Ok(())
}

pub(super) async fn wait_for_batch(pool: &PgPool, sources: &[String]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (succeeded, failed): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE status = 'succeeded'),
                    count(*) FILTER (WHERE status = 'failed')
             FROM scheduler_tasks
             WHERE task_type = 'private-ca-certificate-renewal'
               AND input ->> 'certificate_id' = ANY($1)",
        )
        .bind(sources)
        .fetch_one(pool)
        .await?;
        ensure!(failed == 0, "a renewal task failed");
        if succeeded == sources.len() as i64 {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "renewal batch timed out");
        sleep(Duration::from_millis(100)).await;
    }
}

pub(super) async fn verify_batch(
    pool: &PgPool,
    sources: &[String],
    ca: &TestRenewalCa,
) -> Result<BTreeMap<String, usize>> {
    let (tasks, orders, claims): (i64, i64, i64) = sqlx::query_as(
        "SELECT
           (SELECT count(*) FROM scheduler_tasks
            WHERE task_type = 'private-ca-certificate-renewal'
              AND input ->> 'certificate_id' = ANY($1)),
           (SELECT count(*) FROM certificate_orders
            WHERE idempotency_key LIKE 'private-ca-renewal:%'),
           (SELECT count(*) FROM private_ca_renewal_signer_calls
            WHERE source_certificate_id = ANY($1))",
    )
    .bind(sources)
    .fetch_one(pool)
    .await?;
    ensure!(
        tasks == sources.len() as i64 && orders == tasks && claims == tasks,
        "unexpected task, renewal order, or signer claim count"
    );
    let mut workers = BTreeMap::new();
    let mut certificates = BTreeSet::new();
    let mut serials = BTreeSet::new();
    for source in sources {
        let rows: Vec<RenewalResult> = sqlx::query_as(
            "SELECT task.status AS task_status, claim.worker_id, claim.state AS claim_status,
                    issued.id AS certificate_id, issued.serial_number,
                    original.status AS original_status, task.attempts AS task_attempts,
                    claim.attempt AS claim_attempt
             FROM scheduler_tasks task
             JOIN scheduler_claims claim ON claim.task_id = task.id
             JOIN private_ca_renewal_signer_calls signing
               ON signing.source_certificate_id = task.input ->> 'certificate_id'
             JOIN issued_certificates issued ON issued.order_id = signing.order_id
             JOIN issued_certificates original ON original.id = signing.source_certificate_id
             WHERE task.task_type = 'private-ca-certificate-renewal'
               AND task.input ->> 'certificate_id' = $1",
        )
        .bind(source)
        .fetch_all(pool)
        .await?;
        ensure!(rows.len() == 1, "expected one completed renewal per source");
        let result = &rows[0];
        ensure!(
            result.task_status == "succeeded"
                && result.claim_status == "succeeded"
                && result.original_status == "issued",
            "unexpected renewal or source status"
        );
        ensure!(
            result.task_attempts == 1 && result.claim_attempt == 1,
            "unexpected renewal retry or repeated claim"
        );
        ensure!(
            certificates.insert(result.certificate_id.clone())
                && serials.insert(result.serial_number.clone()),
            "renewals must have distinct certificates and serials"
        );
        *workers.entry(result.worker_id.clone()).or_insert(0) += 1;
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued'
               AND detail LIKE '%;certificate_id=' || $1 || ';%'",
        )
        .bind(&result.certificate_id)
        .fetch_one(pool)
        .await?;
        ensure!(
            audit_count == 1,
            "expected one issuance audit per certificate"
        );
    }
    ensure!(
        workers.len() == 2
            && workers.contains_key("batch-worker-a")
            && workers.contains_key("batch-worker-b"),
        "both workers must complete at least one task"
    );
    ensure!(
        ca.sign_count()? == sources.len(),
        "unexpected CA signature count"
    );
    Ok(workers)
}

pub(super) async fn create_runtime_role(pool: &PgPool, role: &str, password: &str) -> Result<()> {
    let sql = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await?;
    db::grant_runtime_database_permissions(pool, role).await
}

async fn exercise(pool: &PgPool, database: &str, role: &str, password: &str) -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = runtime_fixture::generate_csr()?;
    let fixture = runtime_fixture::seed_fixture(pool, &csr, ca.root_sha256()).await?;
    let sources = seed_sources(pool, &fixture).await?;
    let (orders, tasks, claims): (i64, i64, i64) = sqlx::query_as(
        "SELECT
           (SELECT count(*) FROM certificate_orders
            WHERE idempotency_key LIKE 'private-ca-renewal:%'),
           (SELECT count(*) FROM scheduler_tasks
            WHERE task_type = 'private-ca-certificate-renewal'),
           (SELECT count(*) FROM private_ca_renewal_signer_calls)",
    )
    .fetch_one(pool)
    .await?;
    ensure!(
        orders == 1 && tasks == 0 && claims == 0 && ca.sign_count()? == 0,
        "expected only the fixture's precreated renewal order"
    );
    create_runtime_role(pool, role, password).await?;
    let mut url = url::Url::parse(database)?;
    url.set_username(role)
        .map_err(|_| anyhow::anyhow!("runtime role"))?;
    url.set_password(Some(password))
        .map_err(|_| anyhow::anyhow!("runtime password"))?;
    let runtime = db::init_db_pool(url.as_str()).await?;
    let restricted: bool = sqlx::query_scalar(
        "SELECT NOT rolsuper AND NOT rolbypassrls
           AND current_user <> pg_get_userbyid(datdba)
         FROM pg_roles CROSS JOIN pg_database
         WHERE rolname = current_user AND datname = current_database()",
    )
    .fetch_one(&runtime)
    .await?;
    ensure!(
        restricted,
        "worker role must be restricted and not own the database"
    );
    runtime.close().await;

    let mut first_url = url.clone();
    first_url
        .query_pairs_mut()
        .append_pair("application_name", "batch-worker-a");
    let mut second_url = url.clone();
    second_url
        .query_pairs_mut()
        .append_pair("application_name", "batch-worker-b");

    let directory = runtime_fixture::TestDirectory::new()?;
    let policy = directory.0.join("policy.json");
    fs::write(&policy, serde_json::to_vec(&fixture.policy_json)?)?;
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o600))?;
    let (_source, socket) = runtime_fixture::start_source(&directory.0, &csr)?;
    let _issuer = ca.start(&fixture.policy, 0)?;

    // Hold claim inserts until both real processes reach their first task.
    let mut gate = pool.begin().await?;
    sqlx::query("LOCK TABLE scheduler_claims IN SHARE MODE")
        .execute(&mut *gate)
        .await?;
    let started = Instant::now();
    let mut first = start_configured_worker(
        first_url.as_str(),
        &socket,
        &ca.socket_path(),
        &policy,
        "batch-worker-a",
        2,
    )?;
    let mut second = start_configured_worker(
        second_url.as_str(),
        &socket,
        &ca.socket_path(),
        &policy,
        "batch-worker-b",
        2,
    )?;
    wait_for_claim_contenders(pool).await?;
    gate.commit().await?;
    wait_for_batch(pool, &sources).await?;
    let first_order: String = sqlx::query_scalar(
        "SELECT order_id FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1",
    )
    .bind(&fixture.source_id)
    .fetch_one(pool)
    .await?;
    ensure!(
        first_order == fixture.order_id,
        "precreated renewal order was not used"
    );
    let completed_ms = started.elapsed().as_millis();
    let shares = verify_batch(pool, &sources, &ca).await?;
    observe_rescans(pool, &["batch-worker-a", "batch-worker-b"]).await?;
    ensure!(
        first.0.try_wait()?.is_none() && second.0.try_wait()?.is_none(),
        "worker exited early"
    );
    ensure!(
        verify_batch(pool, &sources, &ca).await? == shares,
        "rescan changed worker claims"
    );
    first.stop().await?;
    second.stop().await?;
    println!(
        "T7_RENEWAL_BATCH sources={} workers={:?} scan_limit=2 completed_ms={} observed_rescan_rounds=2",
        sources.len(),
        shares,
        completed_ms
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn renewal_workers_drain_batch_once() -> Result<()> {
    let configured = std::env::var("TEST_DATABASE_URL")?;
    let configured = url::Url::parse(&configured)?;
    ensure!(
        configured.scheme() == "postgres"
            && configured.host_str() == Some("127.0.0.1")
            && configured.port().is_some()
            && configured.username() == "keylo_renewal_batch"
            && configured.path() == "/keylo_renewal_batch"
            && configured.query().is_none()
            && configured.fragment().is_none(),
        "batch acceptance requires the isolated loopback test database"
    );
    let (maintenance, database, pool) = support::fresh_database().await?;
    let role = format!("keylo_batch_{}", Uuid::new_v4().simple());
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut url = url::Url::parse(&maintenance)?;
    url.set_path(&format!("/{database}"));
    let result = exercise(&pool, url.as_str(), &role, &password).await;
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
