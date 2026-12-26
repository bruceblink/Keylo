//! First installation creates native Keylo identity and organization records in one transaction.

use super::browser::constant_time_equal;
use crate::db;
use crate::utils::validate_password_complexity;
use anyhow::{Error, Result};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const ADMIN_ROLE: &str = "keylo-console-org-admin";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationRequest {
    pub installation_credential: String,
    pub organization_name: String,
    pub administrator: Administrator,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Administrator {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct InstallationResult {
    pub organization_id: String,
    pub administrator_id: String,
}

impl InstallationRequest {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.installation_credential.is_empty() {
            return Err("installation_credential");
        }
        let name = &self.organization_name;
        if name.trim().is_empty()
            || name.chars().count() > 200
            || name.chars().any(char::is_control)
        {
            return Err("organization_name");
        }
        validate_new_account(&self.administrator.username, &self.administrator.password).map_err(
            |field| match field {
                "username" => "administrator.username",
                _ => "administrator.password",
            },
        )
    }
}

/// Apply the same new-account policy to installation and invitation acceptance.
pub(super) fn validate_new_account(username: &str, password: &str) -> Result<(), &'static str> {
    if username.is_empty()
        || username != username.trim()
        || username.len() > 255
        || username.chars().any(char::is_control)
    {
        return Err("username");
    }
    if password.len() > 72 || validate_password_complexity(password).is_err() {
        return Err("password");
    }
    Ok(())
}

pub enum InstallError {
    AlreadyInstalled,
    Forbidden,
    Unavailable,
}

/// Existing users or an old completed setup also close the new installation route.
/// A malformed completion marker fails closed.
pub async fn is_installed(pool: &PgPool) -> Result<bool> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let installed = installed_in_transaction(&mut tx).await?;
    tx.commit().await?;
    Ok(installed)
}

async fn installed_in_transaction(tx: &mut Transaction<'_, Postgres>) -> Result<bool> {
    let completed = db::installation_completed(&mut **tx).await?;
    let users_exist: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users)")
        .fetch_one(&mut **tx)
        .await?;
    Ok(completed || users_exist)
}

/// A successful commit consumes the installation opportunity. The deployment
/// credential is never stored, and no session is created by this operation.
pub async fn install(
    pool: &PgPool,
    expected_credential: Option<&str>,
    request: InstallationRequest,
    request_id: &str,
) -> Result<InstallationResult, InstallError> {
    if is_installed(pool).await.map_err(|error| {
        log_database_failure(request_id, "preflight", &error);
        InstallError::Unavailable
    })? {
        return Err(InstallError::AlreadyInstalled);
    }
    let expected = expected_credential
        .filter(|value| !value.is_empty())
        .ok_or(InstallError::Unavailable)?;
    if !constant_time_equal(expected, &request.installation_credential) {
        return Err(InstallError::Forbidden);
    }
    let password = request.administrator.password;
    let password_hash =
        tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
            .await
            .map_err(|_| InstallError::Unavailable)?
            .map_err(|_| InstallError::Unavailable)?;
    let result = install_transaction(
        pool,
        &request.organization_name,
        &request.administrator.username,
        &password_hash,
        request_id,
    )
    .await;
    match result {
        Ok(result) => Ok(result),
        Err(TransactionError::AlreadyInstalled) => Err(InstallError::AlreadyInstalled),
        Err(TransactionError::Database { stage, error }) => {
            log_database_failure(request_id, stage, &error);
            Err(InstallError::Unavailable)
        }
    }
}

enum TransactionError {
    AlreadyInstalled,
    Database { stage: &'static str, error: Error },
}

fn database_error(stage: &'static str, error: impl Into<Error>) -> TransactionError {
    TransactionError::Database {
        stage,
        error: error.into(),
    }
}

impl From<anyhow::Error> for TransactionError {
    fn from(error: anyhow::Error) -> Self {
        database_error("transaction", error)
    }
}

impl From<sqlx::Error> for TransactionError {
    fn from(error: sqlx::Error) -> Self {
        database_error("transaction", error)
    }
}

/// Report only fixed stages, error classes and SQLSTATE. Error text may contain data.
fn log_database_failure(request_id: &str, stage: &'static str, error: &Error) {
    let sql_error = error.downcast_ref::<sqlx::Error>();
    let failure = match sql_error {
        Some(sqlx::Error::PoolTimedOut) => "acquire_timeout",
        Some(sqlx::Error::PoolClosed) => "pool_closed",
        Some(sqlx::Error::Io(_)) => "connection",
        Some(sqlx::Error::Database(_)) => "database",
        Some(_) => "driver",
        None => "internal",
    };
    let sqlstate = sql_error
        .and_then(|error| error.as_database_error())
        .and_then(|error| error.code())
        .filter(|code| code.len() == 5 && code.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    tracing::warn!(
        request_id,
        stage,
        failure,
        sqlstate = sqlstate.as_deref().unwrap_or("none"),
        "Console installation database operation failed"
    );
}

async fn install_transaction(
    pool: &PgPool,
    organization_name: &str,
    username: &str,
    password_hash: &str,
    request_id: &str,
) -> Result<InstallationResult, TransactionError> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(db::SETUP_INITIALIZATION_LOCK_ID)
        .execute(&mut *tx)
        .await
        .map_err(|e| database_error("installation_lock", e))?;
    if installed_in_transaction(&mut tx).await? {
        return Err(TransactionError::AlreadyInstalled);
    }
    let user_id = Uuid::new_v4().to_string();
    let principal_id = format!("user-{user_id}");
    let organization_id = Uuid::new_v4().to_string();
    let tenant_id = Uuid::new_v4().to_string();
    create_identity(&mut tx, &user_id, &principal_id, username, password_hash).await?;
    create_organization(
        &mut tx,
        &tenant_id,
        &organization_id,
        organization_name,
        &principal_id,
    )
    .await?;
    db::set_tenant_context_for_organization(&mut tx, &principal_id, &organization_id).await?;
    sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail, tenant_id) VALUES ($1, 'console.installation', $2, $3, $4)")
        .bind(Uuid::new_v4().to_string()).bind(&principal_id)
        .bind(serde_json::json!({"organization_id": organization_id, "request_id": request_id}).to_string())
        .bind(&tenant_id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('console.installation.completed', 'true'::jsonb)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()")
        .execute(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!(
        request_id,
        organization_id,
        administrator_id = user_id,
        "Console installation completed"
    );
    Ok(InstallationResult {
        organization_id,
        administrator_id: user_id,
    })
}

async fn create_identity(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    principal_id: &str,
    username: &str,
    password_hash: &str,
) -> Result<()> {
    // The API does not collect email. This non-deliverable address stays unverified.
    sqlx::query(
        "INSERT INTO users (id, username, email, email_verified, user_class, password_hash, active)
                 VALUES ($1, $2, $3, FALSE, 'external_customer', $4, TRUE)",
    )
    .bind(user_id)
    .bind(username)
    .bind(format!("{user_id}@keylo.invalid"))
    .bind(password_hash)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO principals (id, principal_type, subject, ref_id, display_name, active)
                 VALUES ($1, 'user', $2, $3, $4, TRUE)",
    )
    .bind(principal_id)
    .bind(format!("user:{user_id}"))
    .bind(user_id)
    .bind(username)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn create_organization(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    organization_id: &str,
    name: &str,
    principal_id: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $1, $2)")
        .bind(tenant_id)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, tenant_id)
                 VALUES ($1, $1, $2, 'customer', $3)",
    )
    .bind(organization_id)
    .bind(name)
    .bind(tenant_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO organization_memberships (organization_id, principal_id, status, management_role)
                 VALUES ($1, $2, 'active', 'admin')")
        .bind(organization_id).bind(principal_id).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id, assigned_by)
                 VALUES ($1, $2, $3, $2)")
        .bind(organization_id).bind(principal_id).bind(ADMIN_ROLE).execute(&mut **tx).await?;
    Ok(())
}
