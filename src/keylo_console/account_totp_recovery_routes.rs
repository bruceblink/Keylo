//! 恢复码管理使用登录会话。换绑使用登录前的来源与 CSRF 保护。

use super::{
    account_totp as totp, account_totp_recovery as recovery, account_totp_routes as account_routes,
    browser,
    routes::{self, RequestId},
    session_routes, sessions,
};
use crate::{
    handlers::{extract_client_ip, PeerAddr},
    state::{AppState, LoginLockoutError},
};
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use serde::Deserialize;
use std::net::SocketAddr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RegenerateRequest {
    password: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartRequest {
    username: String,
    password: String,
    code: Option<String>,
    recovery_code: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfirmRequest {
    enrollment_id: String,
    code: String,
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (token, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:recovery:read",
        false,
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    account_routes::respond(
        recovery::remaining(pool, &token, &snapshot).await,
        &state,
        &id,
        false,
    )
}

pub(super) async fn notifications(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (token, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:notifications",
        false,
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    account_routes::respond(
        recovery::notifications(pool, &token, &snapshot).await,
        &state,
        &id,
        false,
    )
}

pub(super) async fn regenerate(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<RegenerateRequest>, JsonRejection>,
) -> Response {
    let (token, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:recovery:write",
        true,
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Ok(Json(input)) = payload else {
        return routes::invalid(&id, None);
    };
    if !totp::valid_password(&input.password) || !totp::valid_code(&input.code) {
        return routes::invalid(&id, None);
    }
    if let Err(response) = account_routes::password(&state, &id, &snapshot, input.password).await {
        return *response;
    }
    if let Err(response) = account_routes::otp_allowed(&state, &id, &snapshot).await {
        return *response;
    }
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let result = recovery::regenerate(pool, &token, &snapshot, &input.code, &key, &id.0).await;
    if matches!(result, Ok(totp::Outcome::InvalidCode)) {
        let principal = format!(
            "console:account:totp:{}",
            browser::token_digest(&snapshot.account.id)
        );
        if state
            .record_login_failure(&principal, 5, state.config.login_lockout_seconds)
            .await
            .is_err()
        {
            return routes::unavailable(&id);
        }
    }
    account_routes::respond(result, &state, &id, false)
}

/// 匿名浏览器状态只用于绑定换绑请求，不授予正常会话。
fn browser_context(state: &AppState, headers: &HeaderMap) -> Option<(String, Option<String>)> {
    let browser = session_routes::browser_state(state, headers)?;
    browser::valid_write(headers, &state.config.cors_allowed_origins, &browser).then(|| {
        (
            browser::token_digest(&browser.csrf),
            browser.session_token().map(str::to_owned),
        )
    })
}

fn lock_error(state: &AppState, id: &RequestId, error: LoginLockoutError) -> Response {
    match error {
        LoginLockoutError::Locked => routes::rate_limited(id, state),
        LoginLockoutError::Unavailable => routes::unavailable(id),
    }
}

async fn public_limit(
    state: &AppState,
    id: &RequestId,
    key: &str,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Option<Response> {
    if let Some(response) =
        routes::rate_failure(state, id, "console:totp:rebind:global", true).await
    {
        return Some(response);
    }
    let ip = extract_client_ip(headers, peer, state.config.trust_proxy_headers);
    let source = format!("console:totp:rebind:source:{ip}");
    if let Some(response) = routes::rate_failure(state, id, &source, true).await {
        return Some(response);
    }
    routes::rate_failure(state, id, key, false).await
}

pub(super) async fn start(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<StartRequest>, JsonRejection>,
) -> Response {
    let Some((browser_hash, session_token)) = browser_context(&state, &headers) else {
        return routes::forbidden(&id);
    };
    if query.is_some() {
        return routes::invalid(&id, Some("query"));
    }
    let Ok(Json(input)) = payload else {
        return routes::invalid(&id, None);
    };
    if !super::session_routes::valid_username(&input.username)
        || !totp::valid_password(&input.password)
        || !recovery::valid_proof(input.code.as_deref(), input.recovery_code.as_deref())
    {
        return routes::invalid(&id, None);
    }
    let principal = format!(
        "console:password:{}",
        browser::token_digest(&input.username)
    );
    if let Some(response) = public_limit(&state, &id, &principal, &headers, peer).await {
        return response;
    }
    match state.is_login_locked(&principal).await {
        Ok(false) => {}
        Ok(true) => return routes::rate_limited(&id, &state),
        Err(error) => return lock_error(&state, &id, error),
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let session_snapshot = if let Some(token) = session_token.as_deref() {
        match totp::snapshot(pool, token).await {
            Ok(Some(snapshot))
                if snapshot.account.username == input.username && input.recovery_code.is_none() =>
            {
                Some(snapshot)
            }
            Ok(_) => return routes::forbidden(&id),
            Err(_) => return routes::unavailable(&id),
        }
    } else {
        None
    };
    let account = match sessions::password_account(pool, &input.username).await {
        Ok(account) => account,
        Err(_) => return routes::unavailable(&id),
    };
    let hash = account
        .as_ref()
        .and_then(|account| account.password_hash.clone());
    let password = input.password;
    let verified = tokio::task::spawn_blocking(move || match hash {
        Some(hash) => bcrypt::verify(password, &hash).unwrap_or(false),
        None => {
            let _ = bcrypt::hash(browser::random_token(), bcrypt::DEFAULT_COST);
            false
        }
    })
    .await;
    let Ok(verified) = verified else {
        return routes::unavailable(&id);
    };
    let Some(account) = account.filter(|_| verified) else {
        return failed(&state, &id, &principal).await;
    };
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let result = recovery::start(
        pool,
        &account,
        recovery::StartProof {
            code: input.code.as_deref(),
            recovery: input.recovery_code.as_deref(),
            browser_hash: &browser_hash,
            request: &id.0,
            session: session_token.as_deref().zip(session_snapshot.as_ref()),
        },
        &key,
    )
    .await;
    if matches!(result, Ok(totp::Outcome::InvalidCode)) {
        return failed(&state, &id, &principal).await;
    }
    if matches!(result, Ok(totp::Outcome::Applied(_))) {
        let _ = state.clear_login_failures(&principal).await;
    }
    account_routes::respond(result, &state, &id, false)
}

async fn failed(state: &AppState, id: &RequestId, principal: &str) -> Response {
    if let Err(error) = state
        .record_login_failure(
            principal,
            state.config.max_failed_login_attempts,
            state.config.login_lockout_seconds,
        )
        .await
    {
        return lock_error(state, id, error);
    }
    routes::error(
        id,
        StatusCode::FORBIDDEN,
        "invalid_credentials",
        "账号或验证信息无效。",
    )
}

pub(super) async fn confirm(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<ConfirmRequest>, JsonRejection>,
) -> Response {
    let Some((browser_hash, session_token)) = browser_context(&state, &headers) else {
        return routes::forbidden(&id);
    };
    if query.is_some() {
        return routes::invalid(&id, Some("query"));
    }
    let Ok(Json(input)) = payload else {
        return routes::invalid(&id, None);
    };
    if !totp::valid_enrollment_id(&input.enrollment_id) || !totp::valid_code(&input.code) {
        return routes::invalid(&id, None);
    }
    let key_name = format!(
        "console:totp:rebind:{}",
        browser::token_digest(&input.enrollment_id)
    );
    if let Some(response) = public_limit(&state, &id, &key_name, &headers, peer).await {
        return response;
    }
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    account_routes::respond(
        recovery::confirm(
            pool,
            &input.enrollment_id,
            &input.code,
            &browser_hash,
            &key,
            &id.0,
            session_token.as_deref(),
        )
        .await,
        &state,
        &id,
        session_token.is_some(),
    )
}
