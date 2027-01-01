//! 原生用户令牌签发。先验证账号和 TOTP，再执行可能撤销会话的策略。

use super::{
    access_scope, claim_role, enforce_refresh_session_policy, is_user_admin,
    map_refresh_session_creation_error, recheck_decision, record_password_login_failure,
    resolve_requested_organization_session_scope, resolve_tenant_for_organization,
};
use crate::{
    errors::AuthError,
    handlers::native_totp_login,
    models::{AuthBody, AuthPayload, Claims, Principal, User},
    state::AppState,
    utils,
};
use axum::Json;
use chrono::Utc;
use sqlx::PgPool;

struct Prepared {
    principal: Principal,
    organization: Option<String>,
    tenant: Option<String>,
    version: i64,
    access_jti: String,
    admin: bool,
}

/// 账号复核与验证码均成功后，才能强制接管已有会话。
async fn prepare(
    state: &AppState,
    db: &PgPool,
    payload: &AuthPayload,
    user: &User,
    source: &str,
) -> Result<Prepared, AuthError> {
    let principal = crate::db::ensure_user_principal(db, &user.id)
        .await
        .map_err(|_| AuthError::DatabaseError("Failed to resolve principal".into()))?
        .filter(|principal| principal.active)
        .ok_or(AuthError::InvalidToken)?;
    let organization = resolve_requested_organization_session_scope(
        db,
        payload.organization_id.as_deref(),
        &principal,
    )
    .await?;
    let tenant = match organization.as_deref() {
        Some(id) => Some(resolve_tenant_for_organization(db, id, &principal.id).await?),
        None => None,
    };
    let version = crate::db::mfa::credential_version(db, &user.id)
        .await
        .map_err(|_| AuthError::InvalidToken)?;
    recheck_decision(
        state
            .recheck_account_login(user, &payload.client_id, organization.as_deref())
            .await,
    )?;
    if payload.totp_code.is_some() {
        let account = format!("mfa:account:{}", user.id);
        let source = format!("mfa:source:{source}");
        if !state
            .allow_auth_request_pair(
                &account,
                state.config.auth_rate_limit_max_requests,
                &source,
                state.config.auth_global_rate_limit_max_requests,
                state.config.auth_rate_limit_window_seconds,
            )
            .await
        {
            return Err(AuthError::TooManyRequests);
        }
    }
    let access_jti = utils::generate_jti();
    if let Err(error) = native_totp_login::verify(
        db,
        &state.config,
        &user.id,
        payload.totp_code.as_deref(),
        &access_jti,
    )
    .await
    {
        if payload.totp_code.is_some() {
            record_password_login_failure(state, &payload.client_id, "auth.token.mfa").await?;
        }
        return Err(error);
    }
    enforce_refresh_session_policy(state, db, &principal, payload.force.unwrap_or(false)).await?;
    let detail = organization.as_deref().map_or_else(
        || "Access token issued".to_owned(),
        |id| format!("Access token issued; organization_id={id}"),
    );
    crate::db::mfa::create_auth_user_audit_log(
        db,
        &user.id,
        &principal.id,
        organization.as_deref(),
        &detail,
    )
    .await
    .map_err(|_| AuthError::DatabaseError("Failed to record login audit".into()))?;
    let admin = is_user_admin(db, &user.id).await;
    Ok(Prepared {
        principal,
        organization,
        tenant,
        version,
        access_jti,
        admin,
    })
}

pub(super) async fn issue(
    state: &AppState,
    db: &PgPool,
    payload: &AuthPayload,
    user: &User,
    client_ip: &str,
    user_agent: Option<&str>,
) -> Result<Json<AuthBody>, AuthError> {
    let prepared = prepare(state, db, payload, user, client_ip).await?;
    let now = Utc::now().timestamp();
    let access = Claims {
        credential_version: Some(prepared.version),
        sub: format!("user:{}", payload.client_id),
        uid: Some(user.id.clone()),
        principal_id: Some(prepared.principal.id.clone()),
        principal_type: Some("user".into()),
        organization_id: prepared.organization.clone(),
        tenant_id: prepared.tenant.clone(),
        customer_support_grant_id: None,
        password_change_required: user.password_change_required,
        iss: state.config.jwt_issuer.clone(),
        aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
        scope: access_scope("user", prepared.admin),
        role: claim_role("user", prepared.admin),
        iat: now,
        exp: now + state.config.token_expiry_seconds,
        jti: prepared.access_jti,
        token_type: "access".into(),
    };
    let refresh = Claims {
        credential_version: Some(prepared.version),
        sub: access.sub.clone(),
        uid: access.uid.clone(),
        principal_id: access.principal_id.clone(),
        principal_type: access.principal_type.clone(),
        organization_id: prepared.organization.clone(),
        tenant_id: prepared.tenant,
        customer_support_grant_id: None,
        password_change_required: user.password_change_required,
        iss: state.config.jwt_issuer.clone(),
        aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
        scope: vec!["refresh".into()],
        role: Vec::new(),
        iat: now,
        exp: now + state.config.refresh_token_expiry_seconds,
        jti: utils::generate_jti(),
        token_type: "refresh".into(),
    };
    let access_token = state.jwt_keys.sign_token(&access)?;
    let refresh_token = state.jwt_keys.sign_token(&refresh)?;
    let session_id = utils::generate_jti();
    let client_id = format!("user:{}", payload.client_id);
    crate::db::create_refresh_session(
        db,
        crate::db::CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &prepared.principal.id,
            client_id: &client_id,
            organization_id: prepared.organization.as_deref(),
            refresh_token_id: &refresh.jti,
            refresh_token: &refresh_token,
            access_jti: &access.jti,
            login_ip: Some(client_ip),
            user_agent,
            expires_at: refresh.exp,
        },
    )
    .await
    .map_err(map_refresh_session_creation_error)?;
    Ok(Json(
        AuthBody::new(
            access_token,
            Some(refresh_token),
            state.config.token_expiry_seconds,
        )
        .with_password_change_required(user.password_change_required),
    ))
}
