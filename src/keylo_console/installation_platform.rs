//! Platform identity, verified MFA and persisted installation settings.

use super::{
    input::{public_origin, TotpEnrollment},
    InstallError, InstallationRequest,
};
use crate::{
    config::Config,
    db,
    models::{encrypt_totp_seed, verify_totp_code},
};
use anyhow::{ensure, Result};
use sqlx::{PgPool, Postgres, Transaction};

pub struct BootstrapSettings {
    pub site_name: String,
    pub public_url: Option<String>,
    pub mfa_setup_available: bool,
    pub mfa_setup_required: bool,
}

/// Read installation settings without exposing any credential or MFA material.
pub async fn bootstrap_settings(
    pool: Option<&PgPool>,
    config: &Config,
) -> Result<BootstrapSettings> {
    let (site, stored_url) = if let Some(pool) = pool {
        (
            db::get_setting(pool, "console.installation.site_name").await?,
            db::get_setting(pool, "console.installation.public_url").await?,
        )
    } else {
        (None, None)
    };
    let site_name = match site {
        Some(value) => value
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid site name setting"))?
            .to_owned(),
        None => "Keylo".to_owned(),
    };
    let configured = config.oidc_public_issuer.as_deref().and_then(public_origin);
    let saved = stored_url
        .as_ref()
        .and_then(|v| v.as_str())
        .and_then(public_origin);
    ensure!(
        stored_url.is_none() || saved.is_some(),
        "invalid public URL setting"
    );
    let single_origin = (config.cors_allowed_origins.len() == 1)
        .then(|| public_origin(&config.cors_allowed_origins[0]))
        .flatten();
    Ok(BootstrapSettings {
        site_name,
        public_url: configured.or(saved).or(single_origin),
        mfa_setup_available: config.mfa_secret_key_bytes().is_ok(),
        mfa_setup_required: config.mfa_require_for_admins,
    })
}

pub(super) struct PreparedTotp {
    encrypted_seed: String,
    step: i64,
}

/// Verify possession before opening the transaction. Never persist a plaintext seed.
pub(super) fn prepare_totp(
    config: &Config,
    enrollment: Option<&TotpEnrollment>,
) -> Result<Option<PreparedTotp>, InstallError> {
    let Some(enrollment) = enrollment else {
        return Ok(None);
    };
    let key = config
        .mfa_secret_key_bytes()
        .map_err(|_| InstallError::Unavailable)?;
    let step = verify_totp_code(
        &enrollment.secret,
        &enrollment.code,
        chrono::Utc::now().timestamp() as u64,
    )
    .map_err(|_| InstallError::Invalid("totp.secret"))?
    .ok_or(InstallError::Invalid("totp.code"))?;
    let encrypted_seed =
        encrypt_totp_seed(&enrollment.secret, &key).map_err(|_| InstallError::Unavailable)?;
    Ok(Some(PreparedTotp {
        encrypted_seed,
        step,
    }))
}

/// Grant the existing Console platform role to an internal employee only.
pub(super) async fn create_platform_role(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<()> {
    let role: Option<String> = sqlx::query_scalar("SELECT id FROM roles WHERE id = 'keylo-console-platform-admin'
        AND name = 'keylo_console_platform_admin' AND scope = 'platform' AND assignable_to = 'user' AND system")
        .fetch_optional(&mut **tx).await?;
    let role = role.ok_or_else(|| anyhow::anyhow!("incompatible platform administrator role"))?;
    let principal: String = sqlx::query_scalar(
        "SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2)")
        .bind(principal)
        .bind(role)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn save_totp(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    enrollment: &PreparedTotp,
) -> Result<()> {
    // The enrollment code is already consumed and cannot be reused for login.
    sqlx::query(
        "INSERT INTO mfa_totp_credentials (user_id, encrypted_seed, enabled_at, last_verified_step)
        VALUES ($1, $2, NOW(), $3)",
    )
    .bind(user_id)
    .bind(&enrollment.encrypted_seed)
    .bind(enrollment.step)
    .execute(&mut **tx)
    .await?;
    db::mfa::record_security_notice(tx, user_id, "totp_enabled").await?;
    Ok(())
}

pub(super) async fn save_settings(
    tx: &mut Transaction<'_, Postgres>,
    request: &InstallationRequest,
) -> Result<()> {
    if !request.is_platform() {
        return Ok(());
    }
    let site = request
        .site_name
        .as_deref()
        .expect("validated site name")
        .trim();
    let url = public_origin(request.public_url.as_deref().expect("validated public URL"))
        .expect("validated public URL");
    for (key, value) in [
        ("console.installation.site_name", site),
        ("console.installation.public_url", url.as_str()),
    ] {
        sqlx::query(
            "INSERT INTO system_settings (key, value) VALUES ($1, $2)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
        )
        .bind(key)
        .bind(serde_json::Value::String(value.to_owned()))
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
