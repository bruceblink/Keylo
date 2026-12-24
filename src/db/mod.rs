use crate::config::Config;
use crate::models::{AuditLogExportEntry, AuditLogExportPage};
use crate::utils::validate_password_complexity;
use anyhow::Result;
use bcrypt::{hash, DEFAULT_COST};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Row, Transaction};
use std::time::Duration;
use uuid::Uuid;

pub mod abac_policy;
pub mod application;
pub mod config_entry;
pub mod customer_support;
pub mod department;
pub mod dictionary;
pub mod email_verification;
pub mod entitlement;
pub mod file;
pub mod identity;
pub mod machine;
pub mod machine_certificate;
pub mod machine_certificate_application;
pub mod mfa;
pub mod notice;
pub mod oauth;
pub mod oauth_provider_migration;
pub mod oauth_state;
pub mod oidc;
pub mod oidc_upstream;
pub mod organization;
pub mod passkey;
pub mod password_reset;
pub mod post;
pub mod principal;
pub mod private_acme;
mod private_acme_dns_challenge_support;
pub mod private_acme_dns_challenges;
pub mod private_acme_dns_grants;
pub mod private_acme_finalize;
#[path = "private_acme_order_validation.rs"]
pub(crate) mod private_acme_order_validation;
pub mod private_acme_orders;
pub mod private_acme_protocol_order_state;
pub mod private_acme_protocol_orders;
pub mod private_acme_signer_call;
pub mod private_ca;
pub mod private_ca_issuance;
pub mod private_ca_renewal;
pub mod private_ca_renewal_operations;
pub mod private_ca_renewal_runtime;
pub mod private_ca_renewal_signer_call;
pub mod private_ca_revocation;
pub mod quota;
pub mod rbac;
pub mod refresh_session;
pub mod resource;
pub mod scheduler;
pub(crate) mod scheduler_backoff;
pub mod scheduler_claim;
pub mod scheduler_worker;
pub mod security_state;
pub mod service;
pub mod service_client;
pub mod service_client_admin;
pub mod settings;
mod super_admin_bootstrap;
pub mod tabular;
pub mod tenant;
pub mod tenant_self_service;
pub mod trust_bundle_version;
pub mod user;

pub use abac_policy::*;
pub use application::*;
pub use config_entry::*;
pub use customer_support::*;
pub use department::*;
pub use dictionary::*;
pub use email_verification::*;
pub use entitlement::*;
pub use file::*;
pub use identity::*;
pub use machine::*;
pub use machine_certificate::*;
pub use machine_certificate_application::*;
pub use mfa::*;
pub use notice::*;
pub use oauth::*;
pub use oauth_state::*;
pub use oidc::*;
pub use oidc_upstream::*;
pub use organization::*;
pub use passkey::*;
pub use password_reset::*;
pub use post::*;
pub use principal::*;
pub use private_acme::*;
pub use private_acme_dns_challenges::*;
pub use private_acme_dns_grants::{
    create_private_acme_dns_grant_with_audit, get_private_acme_dns_grant,
};
pub use private_acme_orders::*;
pub use private_acme_protocol_order_state::record_private_acme_authorization_outcome;
pub use private_acme_protocol_orders::*;
pub use private_ca::*;
pub use private_ca_issuance::*;
pub use private_ca_renewal::*;
pub use private_ca_revocation::*;
pub use quota::*;
pub use rbac::*;
pub use refresh_session::*;
pub use resource::*;
pub use scheduler::*;
pub use scheduler_claim::*;
pub use scheduler_worker::*;
pub use security_state::*;
pub use service_client::*;
pub use service_client_admin::*;
pub use settings::*;
pub use tabular::*;
pub use tenant::*;
pub use tenant_self_service::*;
pub use trust_bundle_version::*;
pub use user::*;

fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Keep every pool creation bounded so an unavailable database fails fast.
const DATABASE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Initialize a bounded database connection pool for request and startup paths.
pub async fn init_db_pool(database_url: &str) -> Result<PgPool> {
    let max_connections: u32 = std::env::var("DB_POOL_SIZE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);

    let pool = tokio::time::timeout(
        DATABASE_CONNECT_TIMEOUT,
        PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(database_url),
    )
    .await??;

    Ok(pool)
}

/// 运行数据库迁移
pub async fn run_migrations(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

/// 为迁移身份创建当前应用表的最小运行身份权限。
pub async fn grant_runtime_database_permissions(pool: &PgPool, runtime_role: &str) -> Result<()> {
    if runtime_role.is_empty()
        || runtime_role.len() > 63
        || !runtime_role
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        anyhow::bail!("DATABASE_RUNTIME_ROLE must be an ASCII database identifier");
    }

    let sql = format!(
        "REVOKE ALL ON SCHEMA public FROM \"{runtime_role}\";
         GRANT USAGE ON SCHEMA public TO \"{runtime_role}\";
         REVOKE ALL ON ALL TABLES IN SCHEMA public FROM \"{runtime_role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{runtime_role}\";
         REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM \"{runtime_role}\";
         REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM \"{runtime_role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{runtime_role}\";
         REVOKE INSERT, UPDATE, DELETE ON public._sqlx_migrations FROM \"{runtime_role}\";
         GRANT SELECT ON public._sqlx_migrations TO \"{runtime_role}\";
         ALTER DEFAULT PRIVILEGES IN SCHEMA public
             REVOKE ALL ON TABLES FROM \"{runtime_role}\";
         ALTER DEFAULT PRIVILEGES IN SCHEMA public
             GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO \"{runtime_role}\";
         ALTER DEFAULT PRIVILEGES IN SCHEMA public
             REVOKE ALL ON SEQUENCES FROM \"{runtime_role}\";
         ALTER DEFAULT PRIVILEGES IN SCHEMA public
             GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO \"{runtime_role}\";"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationStatus {
    pub applied: usize,
    pub expected: usize,
    pub current: bool,
}

/// Read the SQLx migration ledger without changing the database, including checksum validation.
pub async fn migration_status(pool: &PgPool) -> Result<MigrationStatus> {
    let migrator = sqlx::migrate!("./migrations");
    let expected: Vec<(i64, Vec<u8>)> = migrator
        .iter()
        .map(|migration| (migration.version, migration.checksum.to_vec()))
        .collect();
    let rows = sqlx::query(
        "SELECT version, checksum
         FROM _sqlx_migrations
         WHERE success = TRUE
         ORDER BY version",
    )
    .fetch_all(pool)
    .await?;

    let current = rows.len() == expected.len()
        && rows.iter().all(|row| {
            let version: i64 = row.get("version");
            let checksum: Vec<u8> = row.get("checksum");
            expected
                .iter()
                .any(|(expected_version, expected_checksum)| {
                    *expected_version == version && *expected_checksum == checksum
                })
        });

    Ok(MigrationStatus {
        applied: rows.len(),
        expected: expected.len(),
        current,
    })
}

/// 创建客户端
pub async fn create_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: &str,
    name: &str,
    description: Option<&str>,
) -> Result<()> {
    let hashed = hash(client_secret, DEFAULT_COST)?;
    sqlx::query("INSERT INTO clients (id, secret, name, description) VALUES ($1, $2, $3, $4)")
        .bind(client_id)
        .bind(&hashed)
        .bind(name)
        .bind(description)
        .execute(pool)
        .await?;

    Ok(())
}

/// 创建或更新客户端
pub async fn upsert_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: &str,
    name: &str,
    description: Option<&str>,
) -> Result<()> {
    let hashed = hash(client_secret, DEFAULT_COST)?;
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
    .execute(pool)
    .await?;

    let _ = ensure_client_principal(pool, client_id).await?;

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
        .execute(pool)
        .await?;

        let _ = ensure_client_principal(pool, id).await?;
    }

    Ok(())
}

/// 初始化超级管理员用户（可选）
pub async fn seed_super_admin_user(pool: &PgPool, config: &Config) -> Result<()> {
    if !config.enable_super_admin_bootstrap {
        return Ok(());
    }
    super_admin_bootstrap::run(pool, config).await
}

async fn seed_super_admin_user_unlocked(pool: &PgPool, config: &Config) -> Result<()> {
    let username = config
        .super_admin_username
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("SUPER_ADMIN_USERNAME is required when bootstrap is enabled")
        })?;
    let email = config
        .super_admin_email
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("SUPER_ADMIN_EMAIL is required when bootstrap is enabled")
        })?;
    let password = config
        .super_admin_password
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("SUPER_ADMIN_PASSWORD is required when bootstrap is enabled")
        })?;

    if let Err(msg) = validate_password_complexity(password) {
        anyhow::bail!("SUPER_ADMIN_PASSWORD is insecure: {}", msg);
    }

    let super_role = match get_role_by_name(pool, "super_admin").await? {
        Some(role) => role,
        None => create_role(pool, "super_admin", Some("System super administrator")).await?,
    };

    let user = if let Some(existing) = get_user_by_username(pool, username).await? {
        update_user(
            pool,
            &existing.id,
            Some(username),
            Some(email),
            Some(password),
            Some(true),
            None,
        )
        .await?
        .unwrap_or(existing)
    } else if let Some(existing_email) = get_user_by_email(pool, email).await? {
        update_user(
            pool,
            &existing_email.id,
            Some(username),
            Some(email),
            Some(password),
            Some(true),
            None,
        )
        .await?
        .unwrap_or(existing_email)
    } else {
        // 引导管理员直接以内部员工创建，避免先获得普通用户默认角色。
        create_user_with_email_verified_as_class(
            pool,
            username,
            email,
            Some(password),
            false,
            crate::models::USER_CLASS_INTERNAL_EMPLOYEE,
        )
        .await?
    };

    // Bootstrap identities are platform operators, never customer accounts.
    let user = promote_user_to_internal_employee(pool, &user.id, Some("system"))
        .await?
        .unwrap_or(user);

    assign_role_to_user(pool, &user.id, &super_role.id).await?;
    if get_permission_by_name(pool, "admin.full").await?.is_none() {
        let permission =
            create_permission(pool, "admin.full", Some("Full admin permission")).await?;
        let _ = assign_permission_to_role(pool, &super_role.id, &permission.id).await;
    }

    create_audit_log(
        pool,
        "bootstrap.super_admin",
        Some("system"),
        Some(&format!("username={}, user_id={}", username, user.id)),
    )
    .await?;

    Ok(())
}

/// 获取所有活跃客户端
pub async fn get_all_active_clients(pool: &PgPool) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query("SELECT id, secret FROM clients WHERE active = TRUE")
        .fetch_all(pool)
        .await?;

    Ok(rows
        .into_iter()
        .map(|row| (row.get("id"), row.get("secret")))
        .collect())
}

/// 是否存在可用的管理客户端
pub async fn has_active_admin_client(pool: &PgPool) -> Result<bool> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS count FROM clients WHERE active = TRUE AND is_admin_client = TRUE",
    )
    .fetch_one(pool)
    .await?;

    let count: i64 = row.get::<Option<i64>, _>("count").unwrap_or(0);
    Ok(count > 0)
}

/// 获取客户端密钥
/// 获取客户端凭证信息
pub async fn get_client_auth_info(
    pool: &PgPool,
    client_id: &str,
) -> Result<Option<(String, bool)>> {
    let row =
        sqlx::query("SELECT secret, is_admin_client FROM clients WHERE id = $1 AND active = TRUE")
            .bind(client_id)
            .fetch_optional(pool)
            .await?;

    Ok(row.map(|r| {
        let is_admin: bool = r.get("is_admin_client");
        (r.get("secret"), is_admin)
    }))
}

/// 轮换客户端密钥
pub async fn rotate_client_secret(
    pool: &PgPool,
    client_id: &str,
    new_secret: &str,
) -> Result<bool> {
    let hashed = hash(new_secret, DEFAULT_COST)?;
    let result = sqlx::query(
        "UPDATE clients
         SET secret = $2, updated_at = NOW()
         WHERE id = $1 AND active = TRUE",
    )
    .bind(client_id)
    .bind(&hashed)
    .execute(pool)
    .await?;

    if result.rows_affected() > 0 {
        let _ = ensure_client_principal(pool, client_id).await?;
    }

    Ok(result.rows_affected() > 0)
}

/// List one management-client page and report whether another page exists.
pub async fn list_clients_for_admin_page(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<(String, String, Option<String>, bool, i64)>, bool)> {
    let limit = limit.max(0);
    let rows = sqlx::query(
        "SELECT id, name, description, active,
                extract(epoch from updated_at)::bigint as updated_at
         FROM clients
         ORDER BY updated_at DESC
         LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;

    let has_more = rows.len() > limit as usize;
    let page = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| {
            (
                row.get("id"),
                row.get("name"),
                row.get("description"),
                row.get("active"),
                row.get("updated_at"),
            )
        })
        .collect::<Vec<_>>();

    Ok((page, has_more))
}

/// Compatibility wrapper for callers that only need all management clients.
pub async fn list_clients_for_admin(
    pool: &PgPool,
) -> Result<Vec<(String, String, Option<String>, bool, i64)>> {
    let rows = sqlx::query(
        "SELECT id, name, description, active,
                extract(epoch from updated_at)::bigint as updated_at
         FROM clients
         ORDER BY updated_at DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.get("id"),
                row.get("name"),
                row.get("description"),
                row.get("active"),
                row.get("updated_at"),
            )
        })
        .collect())
}

/// 创建管理客户端
pub async fn create_management_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: &str,
    name: &str,
    description: Option<&str>,
    active: bool,
) -> Result<()> {
    let hashed = hash(client_secret, DEFAULT_COST)?;
    sqlx::query(
        "INSERT INTO clients (id, secret, name, description, active, is_admin_client)
         VALUES ($1, $2, $3, $4, $5, TRUE)",
    )
    .bind(client_id)
    .bind(&hashed)
    .bind(name)
    .bind(description)
    .bind(active)
    .execute(pool)
    .await?;

    let _ = ensure_client_principal(pool, client_id).await?;

    Ok(())
}

/// 更新管理客户端
pub async fn update_management_client(
    pool: &PgPool,
    client_id: &str,
    client_secret: Option<&str>,
    name: Option<&str>,
    description: Option<&str>,
    active: Option<bool>,
) -> Result<bool> {
    let hashed_secret: Option<String> = client_secret.map(|s| hash(s, DEFAULT_COST)).transpose()?;
    let result = sqlx::query(
        "UPDATE clients
         SET secret = COALESCE($2, secret),
             name = COALESCE($3, name),
             description = COALESCE($4, description),
             active = COALESCE($5, active),
             updated_at = NOW()
         WHERE id = $1",
    )
    .bind(client_id)
    .bind(hashed_secret.as_deref())
    .bind(name)
    .bind(description)
    .bind(active)
    .execute(pool)
    .await?;

    if result.rows_affected() > 0 {
        let _ = ensure_client_principal(pool, client_id).await?;
    }

    Ok(result.rows_affected() > 0)
}

/// 创建会话记录
pub async fn create_session(
    pool: &PgPool,
    session_id: &str,
    user_id: &str,
    token: &str,
    expires_at: i64,
) -> Result<()> {
    let token_hash = token_hash(token);
    let mut transaction = pool.begin().await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, to_timestamp($4))"
    )
    .bind(session_id)
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;

    Ok(())
}

/// 撤销会话
pub async fn revoke_session(pool: &PgPool, session_id: &str) -> Result<()> {
    let mut transaction = pool.begin().await?;
    crate::db::ensure_scope_for_lookup(&mut transaction).await?;
    let user_id = sqlx::query_scalar::<_, String>("SELECT user_id FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_optional(&mut *transaction)
        .await?;
    if let Some(user_id) = user_id {
        if crate::db::set_tenant_context_for_user(&mut transaction, &user_id)
            .await?
            .is_none()
        {
            crate::db::set_global_scope(&mut transaction).await?;
        }
    } else {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(())
}

/// 获取用户会话
pub async fn get_user_sessions(pool: &PgPool, user_id: &str) -> Result<Vec<String>> {
    let mut transaction = pool.begin().await?;
    if crate::db::set_tenant_context_for_user(&mut transaction, user_id)
        .await?
        .is_none()
    {
        crate::db::set_global_scope(&mut transaction).await?;
    }
    let rows = sqlx::query("SELECT id FROM sessions WHERE user_id = $1 AND expires_at > NOW()")
        .bind(user_id)
        .fetch_all(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(rows.into_iter().map(|row| row.get("id")).collect())
}

/// 创建 Refresh Token
pub async fn create_refresh_token(
    pool: &PgPool,
    token_id: &str,
    client_id: &str,
    token: &str,
    expires_at: i64,
) -> Result<()> {
    let token_hash = token_hash(token);
    sqlx::query(
        "INSERT INTO refresh_tokens (id, client_id, token_hash, expires_at) VALUES ($1, $2, $3, to_timestamp($4))"
    )
    .bind(token_id)
    .bind(client_id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// 验证 Refresh Token
pub async fn validate_refresh_token(
    pool: &PgPool,
    token: &str,
) -> Result<Option<(String, String)>> {
    let token_hash = token_hash(token);
    let row = sqlx::query(
        "SELECT id, client_id FROM refresh_tokens
         WHERE token_hash = $1 AND expires_at > NOW() AND revoked = FALSE",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| (r.get("id"), r.get("client_id"))))
}

/// Atomically validate and revoke a refresh token before issuing a replacement.
pub async fn consume_refresh_token(pool: &PgPool, token: &str) -> Result<Option<(String, String)>> {
    let token_hash = token_hash(token);
    let row = sqlx::query(
        "UPDATE refresh_tokens
         SET revoked = TRUE, revoked_at = NOW()
         WHERE token_hash = $1 AND expires_at > NOW() AND revoked = FALSE
         RETURNING id, client_id",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| (r.get("id"), r.get("client_id"))))
}

/// 撤销 Refresh Token
pub async fn revoke_refresh_token(pool: &PgPool, token_id: &str) -> Result<()> {
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE id = $1")
        .bind(token_id)
        .execute(pool)
        .await?;

    Ok(())
}

pub async fn revoke_refresh_token_by_token(pool: &PgPool, token: &str) -> Result<bool> {
    let token_hash = token_hash(token);
    let result = sqlx::query(
        "UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE token_hash = $1",
    )
    .bind(token_hash)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() > 0)
}

/// 撤销客户端的所有 Refresh Token
pub async fn revoke_client_refresh_tokens(pool: &PgPool, client_id: &str) -> Result<()> {
    sqlx::query(
        "UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE client_id = $1",
    )
    .bind(client_id)
    .execute(pool)
    .await?;

    Ok(())
}

/// 清理过期的 Refresh Token
pub async fn cleanup_expired_refresh_tokens(pool: &PgPool) -> Result<u64> {
    let result = sqlx::query("DELETE FROM refresh_tokens WHERE expires_at <= NOW()")
        .execute(pool)
        .await?;

    Ok(result.rows_affected())
}

/// 将 Token 加入黑名单
pub async fn blacklist_token(
    pool: &PgPool,
    token: &str,
    reason: Option<&str>,
    expires_at: i64,
) -> Result<()> {
    let token_hash = token_hash(token);
    sqlx::query(
        "INSERT INTO blacklisted_tokens (id, token_hash, reason, expires_at)
         VALUES ($1, $2, $3, to_timestamp($4))
         ON CONFLICT (token_hash) DO NOTHING",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(token_hash)
    .bind(reason)
    .bind(expires_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// 检查 Token 是否在黑名单中
pub async fn is_token_blacklisted(pool: &PgPool, token: &str) -> Result<bool> {
    let token_hash = token_hash(token);
    let row = sqlx::query(
        "SELECT 1 FROM blacklisted_tokens
         WHERE token_hash = $1 AND expires_at > NOW() LIMIT 1",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row.is_some())
}

/// 清理过期的黑名单 Token
pub async fn cleanup_expired_blacklisted_tokens(pool: &PgPool) -> Result<u64> {
    let result = sqlx::query("DELETE FROM blacklisted_tokens WHERE expires_at <= NOW()")
        .execute(pool)
        .await?;

    Ok(result.rows_affected())
}

/// 获取所有活跃的黑名单 Token
pub async fn get_active_blacklisted_tokens(pool: &PgPool) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query(
        "SELECT token_hash, extract(epoch from expires_at)::bigint as expires_at
         FROM blacklisted_tokens
         WHERE expires_at > NOW()
         ORDER BY blacklisted_at DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| (row.get("token_hash"), row.get("expires_at")))
        .collect())
}

/// 写入审计日志
pub async fn create_audit_log(
    pool: &PgPool,
    event_type: &str,
    actor: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    crate::db::set_tenant_context_for_actor(&mut transaction, actor).await?;
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(detail)
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;

    Ok(())
}

/// Write one platform audit event in explicit Global scope.
pub async fn create_audit_log_in_global_scope(
    pool: &PgPool,
    event_type: &str,
    actor: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(detail)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Begin an explicit Global transaction for platform audit administration.
///
/// Audit administration is a platform surface. The transaction must select
/// Global scope before it reads Tenant and NULL audit rows, so FORCE RLS does
/// not fall back to an unset pooled connection.
async fn begin_audit_read_global_transaction<'a>(
    pool: &'a PgPool,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

/// 查询最近审计日志
pub async fn get_recent_audit_logs(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<(String, Option<String>, Option<String>, i64)>> {
    let mut transaction = begin_audit_read_global_transaction(pool).await?;
    let rows = sqlx::query(
        "SELECT event_type, actor, detail, extract(epoch from created_at)::bigint as created_at
         FROM audit_logs
         ORDER BY created_at DESC
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&mut *transaction)
    .await?;
    let logs = rows
        .into_iter()
        .map(|row| {
            (
                row.get("event_type"),
                row.get("actor"),
                row.get("detail"),
                row.get("created_at"),
            )
        })
        .collect();
    transaction.commit().await?;
    Ok(logs)
}

/// 分页查询审计日志
pub async fn list_audit_logs(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<Vec<(String, Option<String>, Option<String>, i64)>> {
    let mut transaction = begin_audit_read_global_transaction(pool).await?;
    let rows = sqlx::query(
        "SELECT event_type, actor, detail, extract(epoch from created_at)::bigint as created_at
         FROM audit_logs
         ORDER BY created_at DESC
         LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let logs = rows
        .into_iter()
        .map(|row| {
            (
                row.get("event_type"),
                row.get("actor"),
                row.get("detail"),
                row.get("created_at"),
            )
        })
        .collect();
    transaction.commit().await?;
    Ok(logs)
}

/// Return a bounded audit-log page and whether another page is available.
pub async fn list_audit_logs_page(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<(String, Option<String>, Option<String>, i64)>, bool)> {
    let limit = limit.clamp(1, 200);
    let offset = offset.max(0);
    let mut transaction = begin_audit_read_global_transaction(pool).await?;
    let rows = sqlx::query(
        "SELECT event_type, actor, detail, extract(epoch from created_at)::bigint as created_at
         FROM audit_logs
         ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
         LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    let logs = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| {
            (
                row.get("event_type"),
                row.get("actor"),
                row.get("detail"),
                row.get("created_at"),
            )
        })
        .collect();
    transaction.commit().await?;
    Ok((logs, has_more))
}

/// Export audit events with a stable `(created_at, id)` cursor.
///
/// The event id is persisted at write time and is returned to consumers as a
/// deduplication key, while the cursor keeps retries and concurrent inserts
/// from changing the meaning of an already delivered page.
pub async fn list_audit_log_export(
    pool: &PgPool,
    limit: i64,
    event_type: Option<&str>,
    cursor: Option<&str>,
) -> Result<AuditLogExportPage> {
    let mut transaction = begin_audit_read_global_transaction(pool).await?;
    let (cursor_created_at_micros, cursor_id) = cursor
        .map(|value| {
            let (micros, id) = value
                .rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid audit export cursor"))?;
            let micros = micros
                .parse::<i64>()
                .map_err(|_| anyhow::anyhow!("invalid audit export cursor"))?;
            if id.is_empty() {
                return Err(anyhow::anyhow!("invalid audit export cursor"));
            }
            Ok((micros, id.to_string()))
        })
        .transpose()?
        .map_or((None, None), |(micros, id)| (Some(micros), Some(id)));

    let rows = sqlx::query(
        "SELECT id, event_type, actor, detail,
                extract(epoch from created_at)::bigint as created_at,
                (extract(epoch from created_at) * 1000000)::bigint as cursor_created_at_micros
         FROM audit_logs
         WHERE ($1::text IS NULL OR event_type = $1)
           AND (
                $2::bigint IS NULL
                OR (extract(epoch from created_at) * 1000000)::bigint < $2
                OR (
                    (extract(epoch from created_at) * 1000000)::bigint = $2
                    AND id < $3
                )
           )
          -- Keep the cursor ordering aligned with the microsecond value that
          -- is returned in `next_cursor`; the `created_at` response alias is
          -- only second-precision and must not control page ordering.
          ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
         LIMIT $4",
    )
    .bind(event_type)
    .bind(cursor_created_at_micros)
    .bind(cursor_id)
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await?;

    let has_more = rows.len() > limit as usize;
    let mut entries = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| AuditLogExportEntry {
            id: row.get("id"),
            event_type: row.get("event_type"),
            actor: row.get("actor"),
            detail: row.get("detail"),
            created_at: row.get("created_at"),
        })
        .collect::<Vec<_>>();

    let next_cursor = if has_more {
        let last = entries
            .last()
            .ok_or_else(|| anyhow::anyhow!("audit export page unexpectedly empty"))?;
        let cursor_created_at_micros = sqlx::query_scalar::<_, i64>(
            "SELECT (extract(epoch from created_at) * 1000000)::bigint
             FROM audit_logs WHERE id = $1",
        )
        .bind(&last.id)
        .fetch_one(&mut *transaction)
        .await?;
        Some(format!("{cursor_created_at_micros}:{}", last.id))
    } else {
        None
    };

    let page = AuditLogExportPage {
        entries: std::mem::take(&mut entries),
        next_cursor,
    };
    transaction.commit().await?;
    Ok(page)
}

/// 清理旧审计日志
pub async fn cleanup_old_audit_logs(pool: &PgPool, retention_days: i64) -> Result<u64> {
    let mut transaction = pool.begin().await?;
    // Audit cleanup is a platform maintenance task. It must choose Global
    // scope explicitly before deleting rows from every Tenant.
    crate::db::set_global_scope(&mut transaction).await?;
    let result = sqlx::query(
        "DELETE FROM audit_logs
         WHERE created_at < NOW() - ($1::text || ' days')::interval",
    )
    .bind(retention_days)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(result.rows_affected())
}
