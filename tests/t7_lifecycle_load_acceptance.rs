//! Bounded local lifecycle measurements. All certificates and identities are test data.
#![cfg(unix)]

use std::{
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{ensure, Context, Result};
use keylo::db;
use serde::Serialize;
use serde_json::json;
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{
    io::AsyncReadExt,
    time::{sleep, timeout},
};

#[path = "support/private_ca_crl_publication_ca.rs"]
mod ca;
#[path = "support/t7_lifecycle_load_issuance.rs"]
mod issuance;
#[path = "support/t7_lifecycle_load_machine.rs"]
mod machine;

const LOAD_SECONDS: u64 = 30;

#[derive(Serialize)]
struct Observation {
    operation: &'static str,
    elapsed_ms: f64,
}

fn observation(operation: &'static str, elapsed_ms: f64) -> Observation {
    Observation {
        operation,
        elapsed_ms,
    }
}

async fn probe_load(probe: machine::Probe, deadline: Instant) -> Result<Vec<Observation>> {
    let mut samples = Vec::new();
    while Instant::now() < deadline {
        let started = Instant::now();
        probe.request().await?;
        samples.push(observation(
            "mtls_handshake_and_probe",
            started.elapsed().as_secs_f64() * 1000.0,
        ));
        tokio::time::sleep_until((started + Duration::from_millis(200)).into()).await;
    }
    Ok(samples)
}

async fn issuance_load(
    issuer: Arc<issuance::Issuer>,
    pool: PgPool,
    deadline: Instant,
) -> Result<Vec<Observation>> {
    let mut samples = Vec::new();
    while Instant::now() < deadline {
        let started = Instant::now();
        let timing = issuer.issue_and_revoke(&pool).await?;
        samples.push(observation("test_ca_sign", timing.sign_ms));
        samples.push(observation("keylo_issue_and_verify", timing.issue_ms));
        samples.push(observation("test_ca_revoke", timing.ca_revoke_ms));
        samples.push(observation("keylo_revoke", timing.revoke_ms));
        tokio::time::sleep_until((started + Duration::from_secs(1)).into()).await;
    }
    Ok(samples)
}

async fn observe(pool: &PgPool, pid: u32) -> Result<Vec<Observation>> {
    let mut samples = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(LOAD_SECONDS);
    while Instant::now() < deadline {
        let started = Instant::now();
        let connection = pool.acquire().await?;
        let acquire_ms = started.elapsed().as_secs_f64() * 1000.0;
        drop(connection);
        samples.push(observation("test_pool_acquire", acquire_ms));
        let (connections, lock_waiters): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(*) FILTER (WHERE wait_event_type = 'Lock') FROM pg_stat_activity WHERE datname = current_database()"
        ).fetch_one(pool).await?;
        let output = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "%cpu=,rss="])
            .output()?;
        ensure!(output.status.success(), "cannot sample Keylo process");
        let text = String::from_utf8(output.stdout)?;
        let mut fields = text.split_whitespace();
        let cpu: f64 = fields.next().context("missing CPU sample")?.parse()?;
        let rss: u64 = fields.next().context("missing RSS sample")?.parse()?;
        println!(
            "T7_LIFECYCLE_RESOURCE {}",
            json!({"connections": connections, "lock_waiters": lock_waiters,
            "keylo_cpu_percent": cpu, "keylo_rss_kib": rss, "test_pool_acquire_ms": acquire_ms})
        );
        sleep(Duration::from_secs(1)).await;
    }
    Ok(samples)
}

/// Control only the Redis container belonging to the script's dedicated project.
fn redis_control(action: &str) -> Result<()> {
    let id = std::env::var("TEST_REDIS_CONTAINER_ID")?;
    let project = std::env::var("TEST_REDIS_COMPOSE_PROJECT")?;
    ensure!(
        project.starts_with("keylo-lifecycle-load-"),
        "unexpected Compose project"
    );
    let labels = Command::new("docker").args(["inspect", "--format",
        "{{ index .Config.Labels \"com.docker.compose.project\" }}|{{ index .Config.Labels \"com.docker.compose.service\" }}", &id]).output()?;
    ensure!(
        labels.status.success()
            && String::from_utf8(labels.stdout)?.trim() == format!("{project}|redis"),
        "unexpected Redis container"
    );
    ensure!(
        Command::new("docker")
            .args([action, &id])
            .stdout(std::process::Stdio::null())
            .status()?
            .success(),
        "Redis control failed"
    );
    Ok(())
}

async fn recover(pool: &PgPool, probe: &machine::Probe, binding: &str) -> Result<()> {
    let mut idle = probe.idle_connection().await?;
    redis_control("stop")?;
    ensure!(
        db::revoke_machine_certificate_binding(pool, binding, Some("load test")).await?,
        "binding was not revoked"
    );
    sleep(Duration::from_secs(2)).await;
    let pending: bool = sqlx::query_scalar(
        "SELECT published_at IS NULL FROM machine_revocation_outbox WHERE binding_id = $1",
    )
    .bind(binding)
    .fetch_one(pool)
    .await?;
    ensure!(pending, "outbox must remain pending during Redis outage");
    let started = Instant::now();
    redis_control("start")?;
    timeout(Duration::from_secs(30), async {
        loop {
            let published: bool = sqlx::query_scalar("SELECT published_at IS NOT NULL FROM machine_revocation_outbox WHERE binding_id = $1")
                .bind(binding).fetch_one(pool).await?;
            if published { break Ok::<_, anyhow::Error>(()); }
            sleep(Duration::from_millis(100)).await;
        }
    }).await.context("outbox recovery timed out")??;
    let mut byte = [0];
    let closed = timeout(Duration::from_secs(30), idle.read(&mut byte))
        .await
        .context("idle TLS did not close")?;
    ensure!(
        matches!(closed, Ok(0) | Err(_)),
        "revoked TLS connection remained open"
    );
    println!(
        "T7_LIFECYCLE_RECOVERY {}",
        json!({"redis_restart_to_published_and_tls_close_ms": started.elapsed().as_secs_f64() * 1000.0,
        "outage_pending": true, "idle_tls_closed": true})
    );
    Ok(())
}

async fn run_load(
    pool: &PgPool,
    service: &machine::Service,
    probe: &machine::Probe,
    issuer: Arc<issuance::Issuer>,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(LOAD_SECONDS);
    let (resources, a, b, c) = tokio::try_join!(
        observe(pool, service.pid()),
        probe_load(probe.clone(), deadline),
        probe_load(probe.clone(), deadline),
        issuance_load(issuer.clone(), pool.clone(), deadline),
    )?;
    let mut samples = resources;
    samples.extend(a);
    samples.extend(b);
    samples.extend(c);
    for sample in &samples {
        println!(
            "T7_LIFECYCLE_OBSERVATION {}",
            serde_json::to_string(sample)?
        );
    }
    for operation in [
        "mtls_handshake_and_probe",
        "test_ca_sign",
        "keylo_issue_and_verify",
        "test_ca_revoke",
        "keylo_revoke",
        "test_pool_acquire",
    ] {
        let mut values: Vec<_> = samples
            .iter()
            .filter(|s| s.operation == operation)
            .map(|s| s.elapsed_ms)
            .collect();
        ensure!(!values.is_empty(), "missing operation samples");
        values.sort_by(f64::total_cmp);
        let percentile = |p: usize| values[(values.len() * p).div_ceil(100).saturating_sub(1)];
        println!(
            "T7_LIFECYCLE_SUMMARY {}",
            json!({"operation": operation, "count": values.len(), "errors": 0,
            "p50_ms": percentile(50), "p95_ms": percentile(95), "p99_ms": percentile(99), "max_ms": values[values.len()-1]})
        );
    }
    issuer.verify_crl(pool).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires dedicated PostgreSQL/Redis and OpenSSL; use scripts/t7_lifecycle_load_acceptance.sh"]
async fn bounded_lifecycle_load_and_recovery() -> Result<()> {
    let database = std::env::var("TEST_DATABASE_URL")?;
    let redis = std::env::var("REDIS_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database)
        .await?;
    keylo::db::run_migrations(&pool).await?;
    let ca = Arc::new(ca::CaFixture::new()?);
    let port = machine::ports()?;
    let (probe, binding) = machine::seed(&pool, &ca, port).await?;
    let issuer = Arc::new(issuance::Issuer::new(&pool, ca.clone()).await?);
    let service = machine::Service::start(&database, &redis, &ca, port)?;
    machine::wait_ready(port)?;
    probe.request().await?;
    println!(
        "T7_LIFECYCLE_CONFIG {}",
        json!({"duration_seconds": LOAD_SECONDS, "tls_workers": 2,
        "tls_max_per_worker_per_second": 5, "issuance_workers": 1, "issuance_max_per_second": 1,
        "test_pool_max_connections": 2})
    );
    run_load(&pool, &service, &probe, issuer).await?;
    recover(&pool, &probe, &binding).await?;
    drop(service);
    pool.close().await;
    Ok(())
}
