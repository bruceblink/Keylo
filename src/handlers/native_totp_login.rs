//! 原生密码登录的 TOTP 验证。恢复码仅用于受限换绑。

use crate::{
    config::Config,
    db,
    errors::AuthError,
    models::{decrypt_totp_seed, verify_totp_code, MFA_RECENT_VERIFICATION_SECONDS},
};
use sqlx::PgPool;

pub(crate) struct ExternalToken<'a> {
    pub user_id: &'a str,
    pub subject: String,
    pub principal_id: Option<String>,
    pub password_change_required: bool,
    pub scope: Vec<String>,
    pub role: Vec<String>,
    pub lifetime: i64,
}

/// 外部登录不能代替本地 TOTP。先记录版本，再检查因子，避免并发换绑产生新令牌。
pub(crate) async fn external_user_token(
    state: &crate::state::AppState,
    pool: &PgPool,
    input: ExternalToken<'_>,
) -> Result<String, AuthError> {
    let version = db::mfa::credential_version(pool, input.user_id)
        .await
        .map_err(|_| AuthError::InvalidToken)?;
    require_no_local_totp(pool, input.user_id).await?;
    let now = chrono::Utc::now().timestamp();
    state.jwt_keys.sign_token(&crate::models::Claims {
        credential_version: Some(version),
        sub: input.subject,
        uid: Some(input.user_id.to_owned()),
        principal_id: input.principal_id,
        principal_type: Some("user".into()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        password_change_required: input.password_change_required,
        iss: state.config.jwt_issuer.clone(),
        aud: crate::models::KEYLO_API_AUDIENCE.into(),
        scope: input.scope,
        role: input.role,
        iat: now,
        exp: now + input.lifetime,
        jti: crate::utils::generate_jti(),
        token_type: "access".into(),
    })
}

pub(super) async fn verify(
    pool: &PgPool,
    config: &Config,
    user: &str,
    code: Option<&str>,
    jti: &str,
) -> Result<(), AuthError> {
    let credential = db::get_totp_credential(pool, user)
        .await
        .map_err(|_| AuthError::DatabaseError("Failed to load MFA state".into()))?;
    let Some(credential) = credential.filter(|c| c.enabled_at.is_some()) else {
        return Ok(());
    };
    let Some(code) =
        code.filter(|code| code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()))
    else {
        return Err(AuthError::MfaRequired);
    };
    let key = config
        .mfa_secret_key_bytes()
        .map_err(|_| AuthError::MfaRequired)?;
    let seed =
        decrypt_totp_seed(&credential.encrypted_seed, &key).map_err(|_| AuthError::MfaRequired)?;
    let now = chrono::Utc::now().timestamp();
    let step = verify_totp_code(&seed, code, now as u64)
        .map_err(|_| AuthError::MfaRequired)?
        .ok_or(AuthError::MfaRequired)?;
    let accepted = db::mfa::consume_login_totp(
        pool,
        user,
        &credential.encrypted_seed,
        step,
        jti,
        now + MFA_RECENT_VERIFICATION_SECONDS,
    )
    .await
    .map_err(|_| AuthError::DatabaseError("Failed to verify MFA".into()))?;
    if accepted {
        Ok(())
    } else {
        Err(AuthError::MfaRequired)
    }
}

pub(crate) async fn require_no_local_totp(pool: &PgPool, user: &str) -> Result<(), AuthError> {
    let credential = db::get_totp_credential(pool, user)
        .await
        .map_err(|_| AuthError::DatabaseError("Failed to load MFA state".into()))?;
    if credential.is_some_and(|c| c.enabled_at.is_some()) {
        return Err(AuthError::MfaRequired);
    }
    Ok(())
}
