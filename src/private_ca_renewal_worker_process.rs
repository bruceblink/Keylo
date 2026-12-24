//! Opt-in standalone renewal worker. The HTTP service never starts this process.

use std::{env, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{ensure, Result};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::{
    config, db,
    private_ca_renewal_csr_source::RenewalCsrSourceClient,
    private_ca_renewal_issuer::RenewalIssuerClient,
    private_ca_renewal_runtime::{
        enqueue_configured_renewals, load_renewal_policies, run_private_ca_renewal_once_with_issuer,
    },
    scheduler_worker::SchedulerWorker,
};

/// Start the explicitly enabled renewal worker using operator-supplied policy.
pub async fn run_from_environment() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "keylo=info".into());
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .try_init();
    config::load_dotenv();
    match env::var("KEYLO_PRIVATE_CA_RENEWAL_WORKER_ENABLED")
        .ok()
        .as_deref()
    {
        None | Some("false" | "0") => {
            tracing::info!("Private CA renewal worker is disabled");
            return Ok(());
        }
        Some("true" | "1") => {}
        _ => anyhow::bail!("KEYLO_PRIVATE_CA_RENEWAL_WORKER_ENABLED must be true or false"),
    }
    let process = ProcessConfig::from_environment()?;
    run(process).await
}

struct ProcessConfig {
    database_url: String,
    source_socket: PathBuf,
    source_uid: u32,
    issuer_socket: PathBuf,
    issuer_uid: u32,
    policy_file: PathBuf,
    worker_id: String,
    poll_seconds: u64,
    lease_seconds: i64,
    shutdown_seconds: u64,
    window_seconds: i64,
    scan_limit: i64,
}

impl ProcessConfig {
    fn from_environment() -> Result<Self> {
        let base_url =
            env::var("DATABASE_URL").map_err(|_| anyhow::anyhow!("DATABASE_URL is required"))?;
        ensure!(!base_url.trim().is_empty(), "DATABASE_URL is required");
        if env::var("ENVIRONMENT").is_ok_and(|value| value.eq_ignore_ascii_case("production")) {
            ensure!(
                !config::database_password_source_is_plaintext(),
                "plaintext database password is not allowed in production"
            );
            ensure!(
                !config::configured_database_url_contains_password()
                    || config::database_password_source_is_encrypted(),
                "plaintext database URL is not allowed in production"
            );
        }
        let password = config::database_password_from_env_result().map_err(anyhow::Error::msg)?;
        let database_url = config::build_database_url(base_url, password);
        let source_socket = absolute_path("KEYLO_PRIVATE_CA_RENEWAL_CSR_SOCKET")?;
        let issuer_socket = absolute_path("KEYLO_PRIVATE_CA_RENEWAL_ISSUER_SOCKET")?;
        let policy_file = absolute_path("KEYLO_PRIVATE_CA_RENEWAL_POLICY_FILE")?;
        let source_uid = required_number("KEYLO_PRIVATE_CA_RENEWAL_CSR_UID")?;
        let issuer_uid = required_number("KEYLO_PRIVATE_CA_RENEWAL_ISSUER_UID")?;
        let worker_id = env::var("KEYLO_PRIVATE_CA_RENEWAL_WORKER_ID")
            .unwrap_or_else(|_| format!("private-ca-renewal-worker-{}", std::process::id()));
        ensure!(
            !worker_id.trim().is_empty()
                && worker_id.len() <= 255
                && !worker_id.chars().any(char::is_control),
            "invalid renewal worker ID"
        );
        let poll_seconds =
            optional_number("KEYLO_PRIVATE_CA_RENEWAL_WORKER_POLL_INTERVAL_SECONDS", 2)?;
        let lease_seconds = optional_number("KEYLO_PRIVATE_CA_RENEWAL_WORKER_LEASE_SECONDS", 60)?;
        let shutdown_seconds =
            optional_number("KEYLO_PRIVATE_CA_RENEWAL_WORKER_SHUTDOWN_GRACE_SECONDS", 5)?;
        let window_seconds = optional_number("KEYLO_PRIVATE_CA_RENEWAL_WINDOW_SECONDS", 3600)?;
        let scan_limit = optional_number("KEYLO_PRIVATE_CA_RENEWAL_SCAN_LIMIT", 100)?;
        ensure!(
            (1..=3600).contains(&poll_seconds)
                && (1..=86400).contains(&lease_seconds)
                && (1..=60).contains(&shutdown_seconds),
            "invalid renewal worker timing"
        );
        ensure!(
            (1..=31_536_000).contains(&window_seconds) && (1..=1000).contains(&scan_limit),
            "invalid renewal scan settings"
        );
        Ok(Self {
            database_url,
            source_socket,
            source_uid,
            issuer_socket,
            issuer_uid,
            policy_file,
            worker_id,
            poll_seconds,
            lease_seconds: lease_seconds as i64,
            shutdown_seconds,
            window_seconds: window_seconds as i64,
            scan_limit: scan_limit as i64,
        })
    }
}

async fn run(config: ProcessConfig) -> Result<()> {
    let policies = Arc::new(load_renewal_policies(&config.policy_file)?);
    ensure!(
        policies
            .iter()
            .all(|p| p.validity_seconds > config.window_seconds as u64),
        "renewal window must be shorter than issued validity"
    );
    let pool = db::init_db_pool(&config.database_url).await?;
    ensure!(
        db::migration_status(&pool).await?.current,
        "run keylo migrate before starting renewal worker"
    );
    let worker = SchedulerWorker::new(
        pool.clone(),
        config.worker_id.clone(),
        1,
        config.lease_seconds,
    )?;
    let source = Arc::new(RenewalCsrSourceClient::new(
        config.source_socket,
        config.source_uid,
        Duration::from_secs(10),
    ));
    let issuer = Arc::new(RenewalIssuerClient::new(
        config.issuer_socket,
        config.issuer_uid,
        Duration::from_secs(10),
    ));
    let shutdown = wait_for_shutdown();
    tokio::pin!(shutdown);
    tracing::info!(worker_id = %config.worker_id, "Private CA renewal worker started");
    let result = loop {
        let iteration = tokio::select! {
            signal = &mut shutdown => break signal,
            result = async {
                let now = chrono::Utc::now().naive_utc();
                let created = enqueue_configured_renewals(&pool, &policies, now, config.window_seconds, config.scan_limit, &config.worker_id).await?;
                if created > 0 { tracing::info!(count = created, "Queued due private CA renewals"); }
                run_private_ca_renewal_once_with_issuer(&worker, &pool, source.clone(), issuer.clone(), policies.clone(), now).await
            } => result,
        };
        match iteration {
            Ok(Some(report)) => {
                tracing::info!(task_id = %report.task_id, attempt = report.attempt, persisted = report.persisted, requeued = report.requeued, "Private CA renewal task finished")
            }
            Ok(None) => {}
            Err(error) => break Err(error),
        }
        tokio::select! {
            signal = &mut shutdown => break signal,
            _ = tokio::time::sleep(Duration::from_secs(config.poll_seconds)) => {},
        }
    };
    worker
        .shutdown(Duration::from_secs(config.shutdown_seconds))
        .await;
    pool.close().await;
    result?;
    tracing::info!(worker_id = %config.worker_id, "Private CA renewal worker stopped");
    Ok(())
}

async fn wait_for_shutdown() -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = terminate.recv() => {},
    }
    Ok(())
}

fn absolute_path(name: &str) -> Result<PathBuf> {
    let path = env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))?;
    ensure!(path.is_absolute(), "{name} must be an absolute path");
    Ok(path)
}

fn required_number(name: &str) -> Result<u32> {
    env::var(name)
        .map_err(|_| anyhow::anyhow!("{name} is required"))?
        .parse()
        .map_err(|_| anyhow::anyhow!("{name} is invalid"))
}

fn optional_number(name: &str, default: u64) -> Result<u64> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|_| anyhow::anyhow!("{name} is invalid")),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(_) => anyhow::bail!("{name} is invalid"),
    }
}
