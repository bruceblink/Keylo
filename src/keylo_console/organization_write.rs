//! Shared browser and transaction checks for organization writes.

use super::{
    browser, organization_policy::RolePolicy, routes, routes::RequestId, session_routes, sessions,
};
use crate::{db, state::AppState};
use anyhow::Result;
use axum::{http::HeaderMap, response::Response};
use sqlx::{PgPool, Postgres, Transaction};

/// Check the browser boundary before opening a write transaction.
pub(super) async fn browser_token(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    permission: &str,
) -> Result<String, Box<Response>> {
    if let Some(response) = routes::rate_failure(state, id, permission, false).await {
        return Err(Box::new(response));
    }
    let Some(browser) = session_routes::browser_state(state, headers) else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    let Some(token) = browser.session_token() else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    if !browser::valid_write(headers, &state.config.cors_allowed_origins, &browser) {
        return Err(Box::new(routes::forbidden(id)));
    }
    if !session_routes::organization_management(state) {
        return Err(Box::new(routes::error(
            id,
            axum::http::StatusCode::NOT_FOUND,
            "not_found",
            "资源不存在或不可见。",
        )));
    }
    Ok(token.to_owned())
}

pub(super) enum WriteAccessError {
    Unauthenticated,
    NotFound,
    Forbidden,
}

/// Holds the organization lock until the caller commits or rolls back.
pub(super) struct WriteAccess<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub session: sessions::LiveSession,
    pub policy: RolePolicy,
    pub totp_enabled: bool,
    pub unsupported_factor: bool,
}

/// Serialize organization writes, then recheck the session and permissions.
/// Read Committed sees the preceding writer's committed bindings after waiting.
pub(super) async fn authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    organization: &str,
    permission: &str,
) -> Result<Result<WriteAccess<'a>, WriteAccessError>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(Err(WriteAccessError::Unauthenticated));
    };
    if session.organization_id.as_deref() != Some(organization) {
        return Ok(Err(WriteAccessError::NotFound));
    }
    // Serialize writers without blocking foreign-key checks by session rotation.
    let locked: Option<String> =
        sqlx::query_scalar("SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE")
            .bind(organization)
            .fetch_optional(&mut *tx)
            .await?;
    if locked.is_none() {
        return Ok(Err(WriteAccessError::NotFound));
    }
    let Some(session) = sessions::lookup_session(&mut tx, token, true).await? else {
        return Ok(Err(WriteAccessError::Unauthenticated));
    };
    if session.organization_id.as_deref() != Some(organization) {
        return Ok(Err(WriteAccessError::NotFound));
    }
    // Factor tables are account-scoped and must be read before selecting tenant scope.
    let Some(account) = sessions::lock_account(&mut tx, &session.user_id).await? else {
        return Ok(Err(WriteAccessError::Unauthenticated));
    };
    let (totp_enabled, passkey, _) = sessions::factor_policy(&mut tx, &account).await?;
    db::set_tenant_context_for_organization(&mut tx, &session.principal_id, organization).await?;
    let permissions =
        sessions::organization_permissions(&mut tx, &session.principal_id, organization).await?;
    let policy = RolePolicy::new(permissions.into_iter().collect());
    if !policy.allows(permission) {
        return Ok(Err(WriteAccessError::Forbidden));
    }
    Ok(Ok(WriteAccess {
        tx,
        session,
        policy,
        totp_enabled,
        unsupported_factor: passkey && !totp_enabled,
    }))
}
