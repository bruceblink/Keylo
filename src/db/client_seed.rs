//! Client seeding keeps each client and its principal in one transaction.

use super::{principal, set_global_scope};
use crate::config::Config;
use anyhow::Result;
use bcrypt::{hash, DEFAULT_COST};
use sqlx::PgPool;

/// 创建或更新客户端
pub async fn upsert_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: &str,
    name: &str,
    description: Option<&str>,
) -> Result<()> {
    let hashed = hash(client_secret, DEFAULT_COST)?;
    let mut transaction = pool.begin().await?;
    set_global_scope(&mut transaction).await?;
    sqlx::query(
        "INSERT INTO clients (id, secret, name, description, active)
         VALUES ($1, $2, $3, $4, TRUE)
         ON CONFLICT (id) DO UPDATE
         SET secret = EXCLUDED.secret,
             name = EXCLUDED.name,
             description = EXCLUDED.description,
             active = TRUE,
             updated_at = NOW()",
    )
    .bind(client_id)
    .bind(&hashed)
    .bind(name)
    .bind(description)
    .execute(&mut *transaction)
    .await?;

    // The client row serializes concurrent creation of its principal.
    principal::upsert_principal_in_transaction(&mut transaction, "client", client_id, name, true)
        .await?;
    transaction.commit().await?;
    Ok(())
}

/// 初始化默认客户端
pub async fn seed_default_clients(pool: &PgPool, config: &Config) -> Result<()> {
    if config.admin_client_id.is_none() || config.admin_client_secret.is_none() {
        tracing::warn!(
            "Admin client seed credentials are incomplete; skipping automatic admin client seed. \
             Complete /setup or provide ADMIN_CLIENT_SECRET only for automatic seed."
        );
    }
    seed_default_clients_with_admin(
        pool,
        config.admin_client_id.as_deref(),
        config.admin_client_secret.as_deref(),
    )
    .await
}

/// 初始化默认客户端（显式传入 admin 凭据，避免全局 env var 竞态）
pub async fn seed_default_clients_with_admin(
    pool: &PgPool,
    admin_client_id: Option<&str>,
    admin_client_secret: Option<&str>,
) -> Result<()> {
    upsert_client(
        pool,
        "web",
        "web-secret",
        "Web Client",
        Some("Default web client"),
    )
    .await?;

    if let (Some(id), Some(secret)) = (admin_client_id, admin_client_secret) {
        // Always upsert the admin client so that the expected secret is written
        // regardless of prior DB state. This prevents 401s in CI (clean DB) and
        // in parallel tests where a stale secret was left from a previous run.
        // is_admin_client=TRUE marks this client as authorised for /v1/admin/token.
        let hashed_admin_secret = hash(secret, DEFAULT_COST)?;
        let mut transaction = pool.begin().await?;
        set_global_scope(&mut transaction).await?;
        sqlx::query(
            "INSERT INTO clients (id, secret, name, description, active, is_admin_client)
             VALUES ($1, $2, 'Admin Client', 'Configured admin client', TRUE, TRUE)
             ON CONFLICT (id) DO UPDATE
             SET secret = EXCLUDED.secret,
                 name = EXCLUDED.name,
                 description = EXCLUDED.description,
                 active = TRUE,
                 is_admin_client = TRUE,
                 updated_at = NOW()",
        )
        .bind(id)
        .bind(&hashed_admin_secret)
        .execute(&mut *transaction)
        .await?;

        principal::upsert_principal_in_transaction(
            &mut transaction,
            "client",
            id,
            "Admin Client",
            true,
        )
        .await?;
        transaction.commit().await?;
    }

    Ok(())
}
