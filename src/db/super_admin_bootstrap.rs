//! Serialize optional administrator bootstrap across Keylo instances.

use anyhow::Result;
use sqlx::{Connection, PgConnection, PgPool};

use crate::config::Config;

/// Hold a database-wide bootstrap lock while the existing seed operations run.
///
/// The lock uses a dedicated connection so waiting instances cannot exhaust
/// the application pool. The transaction releases the lock on completion or
/// connection loss, including when the caller is cancelled.
pub(super) async fn run(pool: &PgPool, config: &Config) -> Result<()> {
    let options = pool.connect_options();
    let mut connection = PgConnection::connect_with(options.as_ref()).await?;
    let mut lock = connection.begin().await?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('keylo:super-admin-bootstrap:v1', 0))",
    )
    .execute(&mut *lock)
    .await?;

    let result = super::seed_super_admin_user_unlocked(pool, config).await;
    let release = lock.rollback().await;
    result?;
    release?;
    Ok(())
}
