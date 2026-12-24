//! Explicit process entry for the private CA CRL refresh worker.
//!
//! The normal Keylo service never starts this worker. An operator must launch
//! the dedicated subcommand and enable it in the worker process environment.

use std::{env, path::PathBuf, time::Duration};

use anyhow::{bail, ensure, Result};
use sqlx::PgPool;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::{
    config, db, private_ca_crl_freshness::default_crl_freshness_policy,
    private_ca_crl_signer_client::PrivateCaCrlSignerClient,
    private_ca_crl_worker::run_private_ca_crl_refresh_once_with_signer_client_with_freshness,
    scheduler_worker::SchedulerWorker,
};

const ENABLED_ENV: &str = "KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED";
const PUBLICATION_ENV: &str = "KEYLO_PRIVATE_CA_CRL_PUBLICATION_ENABLED";
const SIGNER_SOCKET_ENV: &str = "KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET";
const SIGNER_UID_ENV: &str = "KEYLO_PRIVATE_CA_CRL_SIGNER_UID";
const WORKER_ID_ENV: &str = "KEYLO_PRIVATE_CA_CRL_WORKER_ID";
const POLL_INTERVAL_ENV: &str = "KEYLO_PRIVATE_CA_CRL_WORKER_POLL_INTERVAL_SECONDS";
const LEASE_ENV: &str = "KEYLO_PRIVATE_CA_CRL_WORKER_LEASE_SECONDS";
const SHUTDOWN_GRACE_ENV: &str = "KEYLO_PRIVATE_CA_CRL_WORKER_SHUTDOWN_GRACE_SECONDS";

struct ProcessConfig {
    database_url: String,
    signer_socket: PathBuf,
    signer_uid: u32,
    worker_id: String,
    poll_interval: Duration,
    lease_seconds: i64,
    shutdown_grace: Duration,
    publication_enabled: bool,
}

/// Start one independently configured CRL worker process.
///
/// Returning when the enable flag is absent or false proves that normal service
/// configuration cannot start CRL work as a side effect.
pub async fn run_from_environment() -> Result<()> {
    init_logging();
    config::load_dotenv();
    let Some(process_config) = ProcessConfig::from_environment()? else {
        tracing::info!("Private CA CRL worker is disabled");
        return Ok(());
    };
    run(process_config).await
}

async fn run(process_config: ProcessConfig) -> Result<()> {
    let pool = connect_database(&process_config.database_url).await?;
    let worker = SchedulerWorker::new(
        pool.clone(),
        process_config.worker_id.clone(),
        1,
        process_config.lease_seconds,
    )?;
    let client = PrivateCaCrlSignerClient::new_with_peer_uid(
        process_config.signer_socket.clone(),
        Duration::from_secs(10),
        process_config.signer_uid,
    );
    let policy = default_crl_freshness_policy();
    let shutdown = wait_for_shutdown();
    tokio::pin!(shutdown);

    tracing::info!(
        worker_id = %process_config.worker_id,
        signer_peer_uid = process_config.signer_uid,
        poll_interval_seconds = process_config.poll_interval.as_secs(),
        "Private CA CRL worker process started"
    );
    let mut next_publication_scan = tokio::time::Instant::now();
    let run_result = loop {
        if process_config.publication_enabled
            && tokio::time::Instant::now() >= next_publication_scan
        {
            if let Err(error) = crate::private_ca_crl_publication::schedule_due_crl_publications(
                &pool,
                chrono::Utc::now().timestamp(),
            )
            .await
            {
                break Err(error);
            }
            next_publication_scan = tokio::time::Instant::now() + Duration::from_secs(60);
        }
        let iteration = tokio::select! {
            signal_result = &mut shutdown => {
                break signal_result;
            }
            result = async {
                if process_config.publication_enabled {
                    crate::private_ca_crl_publication::run_crl_refresh_with_publication(&worker, &pool, &client).await
                } else {
                    run_private_ca_crl_refresh_once_with_signer_client_with_freshness(
                        &worker, &pool, &client, chrono::Utc::now().timestamp(), policy,
                    ).await
                }
            } => result,
        };
        if let Err(error) = report_iteration(&process_config.worker_id, iteration) {
            break Err(error);
        }
        tokio::select! {
            signal_result = &mut shutdown => {
                break signal_result;
            }
            _ = tokio::time::sleep(process_config.poll_interval) => {}
        }
    };

    let stopped = worker.shutdown(process_config.shutdown_grace).await;
    for report in stopped {
        tracing::warn!(
            worker_id = %report.claim.worker_id,
            task_id = %report.claim.task_id,
            outcome = ?report.outcome,
            "Private CA CRL worker stopped with an incomplete task"
        );
    }
    pool.close().await;
    run_result?;
    tracing::info!(
        worker_id = %process_config.worker_id,
        "Private CA CRL worker process stopped"
    );
    Ok(())
}

fn report_iteration(
    worker_id: &str,
    result: Result<Option<crate::scheduler_worker::SchedulerWorkerReport>>,
) -> Result<()> {
    match result {
        Ok(Some(report)) => {
            tracing::info!(
                worker_id = %worker_id,
                task_id = %report.task_id,
                attempt = report.attempt,
                outcome = ?report.outcome,
                persisted = report.persisted,
                requeued = report.requeued,
                "Private CA CRL refresh task finished"
            );
            Ok(())
        }
        Err(error) => {
            tracing::error!(worker_id = %worker_id, error = %error, "Private CA CRL worker failed");
            Err(error)
        }
        Ok(None) => Ok(()),
    }
}

async fn connect_database(database_url: &str) -> Result<PgPool> {
    let pool = db::init_db_pool(database_url).await?;
    let status = db::migration_status(&pool).await?;
    ensure!(
        status.current,
        "Database migrations are incomplete; run the keylo migrate command before starting the CRL worker"
    );
    Ok(pool)
}

async fn wait_for_shutdown() -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result?;
        }
        _ = terminate.recv() => {}
    }
    Ok(())
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "keylo=info".into());
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .try_init();
}

impl ProcessConfig {
    fn from_environment() -> Result<Option<Self>> {
        if !parse_enabled(env::var(ENABLED_ENV).ok().as_deref())? {
            return Ok(None);
        }

        let database_url = database_url_from_environment()?;
        let signer_socket = required_path(SIGNER_SOCKET_ENV)?;
        ensure!(
            signer_socket.is_absolute(),
            "KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET must be an absolute path"
        );
        let signer_uid = required_number(SIGNER_UID_ENV)?;
        let worker_id = env::var(WORKER_ID_ENV)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| format!("private-ca-crl-worker-{}", std::process::id()));
        ensure!(
            worker_id.len() <= 255 && !worker_id.chars().any(char::is_control),
            "KEYLO_PRIVATE_CA_CRL_WORKER_ID is invalid"
        );
        let poll_interval = Duration::from_secs(optional_number(POLL_INTERVAL_ENV, 2)?);
        ensure!(
            (1..=3_600).contains(&poll_interval.as_secs()),
            "KEYLO_PRIVATE_CA_CRL_WORKER_POLL_INTERVAL_SECONDS must be between 1 and 3600"
        );
        let lease_seconds = optional_number(LEASE_ENV, 60)?;
        ensure!(
            (1..=86_400).contains(&lease_seconds),
            "KEYLO_PRIVATE_CA_CRL_WORKER_LEASE_SECONDS must be between 1 and 86400"
        );
        let shutdown_grace = Duration::from_secs(optional_number(SHUTDOWN_GRACE_ENV, 5)?);
        ensure!(
            (1..=60).contains(&shutdown_grace.as_secs()),
            "KEYLO_PRIVATE_CA_CRL_WORKER_SHUTDOWN_GRACE_SECONDS must be between 1 and 60"
        );

        Ok(Some(Self {
            database_url,
            signer_socket,
            signer_uid,
            worker_id,
            poll_interval,
            lease_seconds: i64::try_from(lease_seconds).map_err(|_| {
                anyhow::anyhow!("KEYLO_PRIVATE_CA_CRL_WORKER_LEASE_SECONDS is invalid")
            })?,
            shutdown_grace,
            publication_enabled: parse_enabled(env::var(PUBLICATION_ENV).ok().as_deref()).map_err(
                |_| {
                    anyhow::anyhow!(
                        "KEYLO_PRIVATE_CA_CRL_PUBLICATION_ENABLED must be true or false"
                    )
                },
            )?,
        }))
    }
}

fn database_url_from_environment() -> Result<String> {
    let base_url =
        env::var("DATABASE_URL").map_err(|_| anyhow::anyhow!("DATABASE_URL is required"))?;
    ensure!(!base_url.trim().is_empty(), "DATABASE_URL is required");
    let environment = env::var("ENVIRONMENT").unwrap_or_else(|_| "development".to_owned());
    if environment.eq_ignore_ascii_case("production") {
        ensure!(
            !config::database_password_source_is_plaintext(),
            "DATABASE_PASSWORD and DATABASE_PASSWORD_FILE are not allowed in production"
        );
        ensure!(
            !config::configured_database_url_contains_password()
                || config::database_password_source_is_encrypted(),
            "DATABASE_URL must not contain a plaintext password in production"
        );
    }
    let password = config::database_password_from_env_result().map_err(anyhow::Error::msg)?;
    Ok(config::build_database_url(base_url, password))
}

fn required_path(name: &str) -> Result<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))
}

fn required_number(name: &str) -> Result<u32> {
    let value = env::var(name).map_err(|_| anyhow::anyhow!("{name} is required"))?;
    value
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("{name} is invalid"))
}

fn optional_number(name: &str, default: u64) -> Result<u64> {
    let Some(value) = env::var(name).ok() else {
        return Ok(default);
    };
    value
        .parse::<u64>()
        .map_err(|_| anyhow::anyhow!("{name} is invalid"))
}

fn parse_enabled(value: Option<&str>) -> Result<bool> {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        None | Some("false" | "0" | "no" | "off") => Ok(false),
        Some("true" | "1" | "yes" | "on") => Ok(true),
        Some(_) => bail!("KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED must be true or false"),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_enabled;

    #[test]
    fn worker_enable_flag_is_default_off_and_strict() {
        assert!(!parse_enabled(None).unwrap());
        assert!(!parse_enabled(Some("false")).unwrap());
        assert!(parse_enabled(Some("true")).unwrap());
        assert!(parse_enabled(Some("invalid")).is_err());
    }
}
