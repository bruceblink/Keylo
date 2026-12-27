//! Password login and session issuance with recorded outcomes.

use super::super::login_attempts::{self, Attempt, Issuance, Terminal};
use super::{
    account_locked, browser, flow_error, issued_cookie, organization_management,
    response_with_cookie, routes, sessions, verification, AppState, BrowserState, FlowError,
    LoginRequest, RequestId,
};
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use sqlx::PgPool;

fn diagnostic(id: &RequestId) {
    tracing::error!(request_id = %id.0, "Console login attempt persistence failed");
}

async fn password_outcome(
    state: &AppState,
    id: &RequestId,
    attempt: &Attempt,
    user: Option<&str>,
    outcome: Terminal,
) {
    if let Some(pool) = state.db.as_deref() {
        if login_attempts::password_outcome(pool, attempt, user, outcome)
            .await
            .is_ok()
        {
            return;
        }
    }
    diagnostic(id);
}

pub(super) fn lock_outcome(error: &crate::state::LoginLockoutError) -> Terminal {
    match error {
        crate::state::LoginLockoutError::Locked => Terminal::Locked,
        crate::state::LoginLockoutError::Unavailable => Terminal::Unavailable,
    }
}

/// Revoke credentials that could not be delivered and close a finalizing attempt.
pub(super) async fn discard(
    pool: &PgPool,
    id: &RequestId,
    session: &sessions::IssuedSession,
    issuance: Option<Issuance<'_>>,
    outcome: Terminal,
) {
    if sessions::revoke(pool, &session.token).await.is_err() {
        tracing::error!(request_id = %id.0, "Undelivered console session revocation failed");
    }
    let result = match issuance {
        Some(Issuance::Password(attempt)) => {
            login_attempts::password_outcome(pool, attempt, Some(&session.view.user.id), outcome)
                .await
        }
        Some(Issuance::Mfa(attempt)) => {
            login_attempts::mfa_issuance_failed(pool, attempt, outcome).await
        }
        None => return,
    };
    if result.is_err() {
        diagnostic(id);
    }
}

/// Seal the cookie, verify the committed session and record success before sending it.
pub(super) async fn issue(
    state: &AppState,
    id: &RequestId,
    pool: &PgPool,
    session: sessions::IssuedSession,
    issuance: Option<Issuance<'_>>,
) -> Response {
    let Some((browser, cookie)) = issued_cookie(state, &session) else {
        discard(pool, id, &session, issuance, Terminal::Unavailable).await;
        return routes::unavailable(id);
    };
    if let Some(issuance) = issuance {
        if login_attempts::success(pool, &session, issuance)
            .await
            .is_err()
        {
            diagnostic(id);
            discard(pool, id, &session, Some(issuance), Terminal::Unavailable).await;
            return routes::unavailable(id);
        }
    }
    response_with_cookie(id, session, browser, cookie)
}

async fn invalid_password(
    state: &AppState,
    id: &RequestId,
    principal: &str,
    attempt: &Attempt,
    user: Option<&str>,
) -> Response {
    if state
        .record_login_failure(
            principal,
            state.config.max_failed_login_attempts,
            state.config.login_lockout_seconds,
        )
        .await
        .is_err()
    {
        password_outcome(state, id, attempt, user, Terminal::Unavailable).await;
        return routes::unavailable(id);
    }
    match state.is_login_locked(principal).await {
        Ok(true) => {
            password_outcome(state, id, attempt, user, Terminal::Locked).await;
            account_locked(id, state)
        }
        Ok(false) => {
            password_outcome(state, id, attempt, user, Terminal::Failed).await;
            flow_error(id, state, FlowError::InvalidCredentials)
        }
        Err(_) => {
            password_outcome(state, id, attempt, user, Terminal::Unavailable).await;
            routes::unavailable(id)
        }
    }
}

pub(super) async fn authenticate(
    state: &AppState,
    id: &RequestId,
    browser: BrowserState,
    payload: LoginRequest,
    headers: &HeaderMap,
) -> Response {
    let principal = format!(
        "console:password:{}",
        browser::token_digest(&payload.username)
    );
    if let Some(response) = routes::rate_failure(state, id, &principal, false).await {
        return response;
    }
    let attempt = Attempt::new(headers);
    match state.is_login_locked(&principal).await {
        Ok(true) => {
            password_outcome(state, id, &attempt, None, Terminal::Locked).await;
            return account_locked(id, state);
        }
        Err(_) => {
            password_outcome(state, id, &attempt, None, Terminal::Unavailable).await;
            return routes::unavailable(id);
        }
        Ok(false) => {}
    }
    let Some(pool) = state.db.as_deref() else {
        diagnostic(id);
        return routes::unavailable(id);
    };
    let account = match sessions::password_account(pool, &payload.username).await {
        Ok(account) => account,
        Err(_) => {
            password_outcome(state, id, &attempt, None, Terminal::Unavailable).await;
            return routes::unavailable(id);
        }
    };
    let user = account.as_ref().map(|account| account.id.clone());
    let hash = account
        .as_ref()
        .and_then(|account| account.password_hash.clone());
    let verified = tokio::task::spawn_blocking(move || match hash {
        Some(hash) => bcrypt::verify(payload.password, &hash).unwrap_or(false),
        None => {
            let _ = bcrypt::hash(browser::random_token(), bcrypt::DEFAULT_COST);
            false
        }
    })
    .await;
    let Ok(verified) = verified else {
        password_outcome(state, id, &attempt, user.as_deref(), Terminal::Unavailable).await;
        return routes::unavailable(id);
    };
    if !verified {
        return invalid_password(state, id, &principal, &attempt, user.as_deref()).await;
    }
    let Some(account) = account else {
        password_outcome(state, id, &attempt, None, Terminal::Unavailable).await;
        return routes::unavailable(id);
    };
    if let Err(error) = state.clear_login_failures(&principal).await {
        password_outcome(state, id, &attempt, Some(&account.id), lock_outcome(&error)).await;
        return match error {
            crate::state::LoginLockoutError::Locked => account_locked(id, state),
            crate::state::LoginLockoutError::Unavailable => routes::unavailable(id),
        };
    }
    match verification::start_login(
        pool,
        &account,
        browser::token_digest(&browser.csrf),
        sessions::LoginPolicy {
            require_admin_mfa: state.config.mfa_require_for_admins,
            totp_available: state.config.mfa_secret_key_bytes().is_ok(),
        },
        &state.config.session_policy,
        organization_management(state),
        &attempt,
    )
    .await
    {
        Ok(Ok(verification::LoginResult::Pending(verification_id))) => (
            StatusCode::ACCEPTED,
            Json(json!({"verification_id": verification_id, "method": "totp"})),
        )
            .into_response(),
        Ok(Ok(verification::LoginResult::Session(session))) => {
            issue(state, id, pool, session, Some(Issuance::Password(&attempt))).await
        }
        Ok(Err(error)) => {
            let outcome = match error {
                FlowError::Locked => Terminal::Locked,
                FlowError::Unavailable => Terminal::Unavailable,
                _ => Terminal::Failed,
            };
            password_outcome(state, id, &attempt, Some(&account.id), outcome).await;
            flow_error(id, state, error)
        }
        Err(_) => {
            tracing::error!(request_id = %id.0, "Console login transaction failed");
            password_outcome(
                state,
                id,
                &attempt,
                Some(&account.id),
                Terminal::Unavailable,
            )
            .await;
            routes::unavailable(id)
        }
    }
}
