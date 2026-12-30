//! Publish committed machine revocations into the PostgreSQL replay stream.
//!
//! Outbox identities are allocated before their transactions commit. A separate
//! publication sequence, allocated while holding a transaction lock, ensures
//! readers cannot skip a later-committing outbox row.

use crate::db::set_global_scope;
use anyhow::{Context, Result};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const PUBLICATION_LOCK: i64 = 1_263_291_725;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_INTERVAL: Duration = Duration::from_millis(500);
const MAX_RETRY: Duration = Duration::from_secs(5);

/// Publish one pending row atomically, or return false when none is available.
///
/// The transaction lock is held through commit. A failed or cancelled attempt
/// rolls back both the stream entry and the outbox acknowledgement.
pub async fn publish_one(pool: &PgPool) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    set_global_scope(&mut transaction).await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(PUBLICATION_LOCK)
        .execute(&mut *transaction)
        .await?;
    let id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM machine_revocation_outbox
         WHERE published_at IS NULL ORDER BY id LIMIT 1 FOR UPDATE",
    )
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(id) = id else {
        transaction.commit().await?;
        return Ok(false);
    };
    sqlx::query("INSERT INTO machine_revocation_stream (outbox_id) VALUES ($1)")
        .bind(id)
        .execute(&mut *transaction)
        .await?;
    let updated = sqlx::query(
        "UPDATE machine_revocation_outbox SET published_at = clock_timestamp()
         WHERE id = $1 AND published_at IS NULL",
    )
    .bind(id)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    anyhow::ensure!(updated == 1, "machine revocation acknowledgement missing");
    transaction
        .commit()
        .await
        .context("commit machine revocation")?;
    Ok(true)
}

/// Owns the retrying publisher until service shutdown.
pub struct MachineRevocationPublisher {
    cancellation: CancellationToken,
    task: JoinHandle<()>,
}

impl MachineRevocationPublisher {
    /// Start the publisher when the database is available.
    pub fn start(pool: Arc<PgPool>) -> Self {
        let cancellation = CancellationToken::new();
        let task = tokio::spawn(run_publisher(pool, cancellation.clone()));
        Self { cancellation, task }
    }

    /// Cancel any pending attempt and wait for its transaction to roll back.
    pub async fn shutdown(self) {
        self.cancellation.cancel();
        let _ = self.task.await;
    }
}

async fn run_publisher(pool: Arc<PgPool>, cancellation: CancellationToken) {
    let mut backoff = IDLE_INTERVAL;
    let mut retrying = false;
    tracing::info!("machine revocation publisher started");
    loop {
        let result = tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            result = timeout(ATTEMPT_TIMEOUT, publish_one(&pool)) => result,
        };
        match result {
            Ok(Ok(published)) => {
                if retrying {
                    tracing::info!("machine revocation publication recovered");
                }
                retrying = false;
                backoff = IDLE_INTERVAL;
                if published {
                    continue;
                }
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
