//! Durable publication of machine certificate lifecycle events.
//!
//! The database trigger records a terminal binding transition in the same
//! transaction. A publisher holds one row lock while appending to Redis and
//! marks it published only after Redis acknowledges it. A lost acknowledgement
//! can duplicate an event, so retries always retain the database row's epoch.
//! Delivery includes polling, Redis retry and consumer replay time. The
//! service does not promise a fixed propagation deadline during an outage.
//! Redis must retain its acknowledged stream across restarts. Losing that
//! stream after publication requires restoring it or replaying the outbox.

use crate::{
    db::set_global_scope, machine_connection_runtime::MachineRevocationEvent,
    machine_revocation_stream::append,
};
use anyhow::{Context, Result};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_INTERVAL: Duration = Duration::from_millis(500);
const MAX_RETRY: Duration = Duration::from_secs(5);

/// Publish one pending row, or return false when no row is currently available.
///
/// Locks are skipped across publishers. The transaction rolls back on Redis,
/// database, timeout, or cancellation errors. Redis may already have accepted
/// the event in those cases, so a later attempt uses the same epoch.
pub async fn publish_one(pool: &PgPool, client: &redis::Client) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    set_global_scope(&mut transaction).await?;
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, certificate_sha256 FROM machine_revocation_outbox
         WHERE published_at IS NULL ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((id, fingerprint)) = row else {
        transaction.commit().await?;
        return Ok(false);
    };
    let event = MachineRevocationEvent::new(fingerprint, u64::try_from(id)?)?;
    timeout(REDIS_TIMEOUT, append(client, &event))
        .await
        .context("machine revocation Redis append timed out")??;
    sqlx::query(
        "UPDATE machine_revocation_outbox SET published_at = clock_timestamp()
         WHERE id = $1 AND published_at IS NULL",
    )
    .bind(id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Owns the retrying publisher until service shutdown.
pub struct MachineRevocationPublisher {
    cancellation: CancellationToken,
    task: JoinHandle<()>,
}

impl MachineRevocationPublisher {
    /// Start whenever PostgreSQL and Redis are configured, including processes
    /// that do not serve a machine listener.
    pub fn start(pool: Arc<PgPool>, redis_url: &str) -> Result<Self> {
        let client =
            redis::Client::open(redis_url).context("invalid revocation Redis configuration")?;
        let cancellation = CancellationToken::new();
        let task = tokio::spawn(run_publisher(pool, client, cancellation.clone()));
        Ok(Self { cancellation, task })
    }

    /// Cancel any pending attempt and wait for its transaction to roll back.
    pub async fn shutdown(self) {
        self.cancellation.cancel();
        let _ = self.task.await;
    }
}

async fn run_publisher(pool: Arc<PgPool>, client: redis::Client, cancellation: CancellationToken) {
    let mut backoff = IDLE_INTERVAL;
    let mut retrying = false;
    tracing::info!("machine revocation publisher started");
    loop {
        let result = tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            result = timeout(ATTEMPT_TIMEOUT, publish_one(&pool, &client)) => result,
        };
        match result {
            Ok(Ok(true)) => {
                if retrying {
                    tracing::info!("machine revocation publication recovered");
                }
                retrying = false;
                backoff = IDLE_INTERVAL;
                continue;
            }
            Ok(Ok(false)) => {
                if retrying {
                    tracing::info!("machine revocation publisher recovered");
                }
                retrying = false;
                backoff = IDLE_INTERVAL;
            }
            _ => {
                if !retrying {
                    tracing::warn!("machine revocation publication failed; retrying");
                }
                retrying = true;
            }
        }
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = tokio::time::sleep(backoff) => {},
        }
        if retrying {
            backoff = (backoff * 2).min(MAX_RETRY);
        }
    }
    tracing::info!("machine revocation publisher stopped");
}
