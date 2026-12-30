//! Periodic, bounded cleanup of expired PostgreSQL security state.

use crate::db::{CleanupDecision, PostgresOAuthTransactionStore, PostgresSecurityStateStore};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle, time::MissedTickBehavior};

const BATCH_SIZE: i64 = 1000;
const INTERVAL: Duration = Duration::from_secs(60);

/// Owns the cleanup task and its shutdown signal.
pub struct SecurityStateCleanup {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl SecurityStateCleanup {
    /// Start one bounded cleanup pass per interval. PostgreSQL skips rows locked
    /// by other instances or online requests.
    pub fn start(pool: Arc<PgPool>) -> Self {
        let (stop, mut stopped) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let oauth = PostgresOAuthTransactionStore::new((*pool).clone());
            let security = PostgresSecurityStateStore::new(&pool);
            loop {
                tokio::select! {
                    biased;
                    _ = stopped.changed() => break,
                    _ = interval.tick() => {}
                }
                cleanup_once(&oauth, &security).await;
            }
        });
        Self { stop, task }
    }

    /// Stop scheduling passes and wait for the current bounded pass to finish.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        if let Err(error) = self.task.await {
            tracing::warn!(%error, "Security state cleanup task stopped unexpectedly");
        }
    }
}

/// Each store deletes at most one batch per table. Failures remain eligible
/// for the next pass, and no active rows are removed.
async fn cleanup_once(
    oauth: &PostgresOAuthTransactionStore,
    security: &PostgresSecurityStateStore<'_>,
) {
    let oauth_rows = oauth.purge_expired(BATCH_SIZE).await;
    let security_rows = security.cleanup_expired(BATCH_SIZE).await;
    match (oauth_rows, security_rows) {
        (
            Ok(oauth_rows),
            CleanupDecision::Removed {
                rows: security_rows,
            },
        ) => {
            if oauth_rows > 0 || security_rows > 0 {
                tracing::info!(oauth_rows, security_rows, "Expired security state removed");
            }
        }
        (oauth, security) => {
            tracing::warn!(
                oauth_succeeded = oauth.is_ok(),
                security_succeeded = matches!(security, CleanupDecision::Removed { .. }),
                "Security state cleanup incomplete; retrying on the next interval"
            );
        }
    }
}
