//! Shared migration steps for startup and explicit deployment commands.

use crate::config::Config;
use anyhow::Result;
use sqlx::PgPool;

/// Apply SQLx migrations, restore runtime grants and check the provider keyring.
/// This step does not seed clients or users. Callers decide whether initialization
/// is appropriate after checking the installation state.
pub(super) async fn apply(pool: &PgPool, config: &Config) -> Result<()> {
    crate::db::run_migrations(pool).await?;
    if let Ok(runtime_role) = std::env::var("DATABASE_RUNTIME_ROLE") {
        if !runtime_role.trim().is_empty() {
            crate::db::grant_runtime_database_permissions(pool, runtime_role.trim()).await?;
            tracing::info!(runtime_role = %runtime_role, "Database runtime role permissions applied");
        }
    }
    crate::db::require_oauth_provider_keyring(pool, config.provider_credential_keyring.as_deref())
        .await?;
    tracing::info!("Database migrations completed");
    Ok(())
}
