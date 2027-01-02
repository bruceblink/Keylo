//! First installation creates native Keylo identity and organization records in one transaction.

use super::browser::constant_time_equal;
use crate::utils::validate_password_complexity;
use crate::{config::Config, db};
use anyhow::{Error, Result};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[path = "installation_input.rs"]
mod input;
#[path = "installation_platform.rs"]
mod platform;
#[path = "installation_platform_grants.rs"]
mod platform_grants;
pub use input::{Administrator, InstallationRequest, TotpEnrollment};
pub use platform::{bootstrap_settings, BootstrapSettings};

const ADMIN_ROLE: &str = "keylo-console-org-admin";

#[derive(Serialize)]
pub struct InstallationResult {
    pub organization_id: Option<String>,
    pub administrator_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_codes: Option<Vec<String>>,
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
    Invalid(&'static str),
    ClientUpgradeRequired,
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
    config: &Config,
    mut request: InstallationRequest,
    request_id: &str,
) -> Result<InstallationResult, InstallError> {
    match request.validate_for(config) {
        Err("mode")
            if request.mode.is_none()
                && matches!(config.mode, crate::config::KeyloMode::SaasPlatform) =>
        {
            return Err(InstallError::ClientUpgradeRequired)
        }
        Err("organization_name")
            if matches!(config.mode, crate::config::KeyloMode::SaasPlatform) =>
        {
            return Err(InstallError::ClientUpgradeRequired)
        }
        Err(field) => return Err(InstallError::Invalid(field)),
        Ok(()) => {}
    }
    if request.totp.is_some() && request.recovery_codes != Some(true) {
        return Err(InstallError::ClientUpgradeRequired);
    }
    if is_installed(pool).await.map_err(|error| {
        log_database_failure(request_id, "preflight", &error);
        InstallError::Unavailable
    })? {
        return Err(InstallError::AlreadyInstalled);
    }
    let expected = config
        .installation_credential
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or(InstallError::Unavailable)?;
    if !constant_time_equal(expected, &request.installation_credential) {
        return Err(InstallError::Forbidden);
    }
    let enrollment = platform::prepare_totp(config, request.totp.as_ref())?;
    let recovery = if enrollment.is_some() {
        Some(
            db::mfa::prepare_recovery_set()
                .await
                .map_err(|_| InstallError::Unavailable)?,
        )
    } else {
        None
    };
    let password = std::mem::take(&mut request.administrator.password);
    let password_hash =
        tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
            .await
            .map_err(|_| InstallError::Unavailable)?
            .map_err(|_| InstallError::Unavailable)?;
    let result = install_transaction(
        pool,
        &request,
        enrollment.as_ref(),
        recovery.as_ref(),
        &password_hash,
        request_id,
    )
    .await;
    match result {
        Ok(mut result) => {
            result.recovery_codes = recovery.map(|set| set.codes);
            Ok(result)
        }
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
    request: &InstallationRequest,
    enrollment: Option<&platform::PreparedTotp>,
    recovery: Option<&db::mfa::RecoverySet>,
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
    create_identity(
        &mut tx,
        &user_id,
        &principal_id,
        &request.administrator.username,
        password_hash,
        request.is_platform(),
    )
    .await?;
    if request.is_platform() {
        platform::create_platform_role(&mut tx, &user_id).await?;
    }
    if let Some(enrollment) = enrollment {
        platform::save_totp(&mut tx, &user_id, enrollment).await?;
        let recovery = recovery.ok_or_else(|| anyhow::anyhow!("missing recovery set"))?;
        db::mfa::replace_recovery_set(&mut tx, &user_id, recovery).await?;
    }
    let organization_id = if let Some(name) = request.organization_name.as_deref() {
        let organization_id = Uuid::new_v4().to_string();
        let tenant_id = Uuid::new_v4().to_string();
        create_organization(&mut tx, &tenant_id, &organization_id, name, &principal_id).await?;
        db::set_tenant_context_for_organization(&mut tx, &principal_id, &organization_id).await?;
        audit_installation(
            &mut tx,
            &principal_id,
            Some(&tenant_id),
            Some(&organization_id),
            request_id,
        )
        .await?;
        Some(organization_id)
    } else {
        audit_installation(&mut tx, &principal_id, None, None, request_id).await?;
        None
    };
    platform::save_settings(&mut tx, request).await?;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('console.installation.completed', 'true'::jsonb)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()")
        .execute(&mut *tx).await?;
    if request.is_platform() {
        platform_grants::create(&mut tx, &user_id).await?;
        if request.deployment_mode.as_deref() == Some("saas-platform") {
            sqlx::query(
                "INSERT INTO system_settings (key, value)
                         VALUES ('console.installation.saas_operator', 'true'::jsonb)",
            )
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    tracing::info!(
        request_id,
        ?organization_id,
        administrator_id = user_id,
        "Console installation completed"
    );
    Ok(InstallationResult {
        organization_id,
        administrator_id: user_id,
        recovery_codes: None,
    })
}

/// Record the installation without storing credentials or MFA material.
async fn audit_installation(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
    tenant: Option<&str>,
    organization: Option<&str>,
    request_id: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail, tenant_id)
        VALUES ($1, 'console.installation', $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(principal)
    .bind(
        serde_json::json!({"organization_id": organization, "request_id": request_id}).to_string(),
    )
    .bind(tenant)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn create_identity(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    principal_id: &str,
    username: &str,
    password_hash: &str,
    platform: bool,
) -> Result<()> {
    // The API does not collect email. This non-deliverable address stays unverified.
    sqlx::query(
        "INSERT INTO users (id, username, email, email_verified, user_class, password_hash, active)
                 VALUES ($1, $2, $3, FALSE, $5, $4, TRUE)",
    )
    .bind(user_id)
    .bind(username)
    .bind(format!("{user_id}@keylo.invalid"))
    .bind(password_hash)
    .bind(if platform {
        "internal_employee"
    } else {
        "external_customer"
    })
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
