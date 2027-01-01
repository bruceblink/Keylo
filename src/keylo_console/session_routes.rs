//! Browser session endpoints. All writes require the same origin and CSRF checks.

use super::{
    browser::{self, BrowserCookies, BrowserState},
    routes::{self, RequestId},
    sessions,
    verification::{self, FlowError},
};
use crate::{mode_manifest::ModeModuleState, state::AppState};
use axum::{
    extract::{rejection::JsonRejection, Extension, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[path = "session_login.rs"]
mod session_login;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerificationRequest {
    verification_id: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OrganizationRequest {
    organization_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ActivityRequest {}

/// 可选的登录标识用于阻止旧标签页操作另一次登录。
fn expected_session(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all("x-session-id").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    if values.next().is_some() || value.is_empty() || value.len() > 128 {
        return Err(());
    }
    Ok(Some(value))
}

fn session_changed(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::CONFLICT,
        "session_changed",
        "登录会话已变更，请刷新会话。",
    )
}

#[derive(Serialize)]
struct SessionResponse {
    #[serde(flatten)]
    session: sessions::SessionView,
    csrf_token: String,
}

pub(super) fn organization_management(state: &AppState) -> bool {
    state
        .config
        .mode
        .mode_manifest()
        .module("organization-management")
        .is_some_and(|module| module.state == ModeModuleState::Enabled)
}

pub(super) fn browser_state(state: &AppState, headers: &HeaderMap) -> Option<BrowserState> {
    let encoded = browser::cookie(headers, browser::SESSION_COOKIE)
        .ok()
        .flatten()?;
    BrowserCookies::new(state.config.jwt_private_key_pem.as_bytes())
        .open(encoded, chrono::Utc::now().timestamp())
}

pub(super) fn unauthenticated(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "会话无效，请重新登录。",
    )
}

fn flow_error(id: &RequestId, state: &AppState, error: FlowError) -> Response {
    match error {
        FlowError::InvalidCredentials => routes::error(
            id,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "账号或验证码无效。",
        ),
        FlowError::Unauthorized => unauthenticated(id),
        FlowError::Forbidden => routes::forbidden(id),
        FlowError::Locked => routes::rate_limited(id, state),
        FlowError::Unavailable => routes::unavailable(id),
    }
}

fn account_locked(id: &RequestId, state: &AppState) -> Response {
    let mut response = routes::rate_limited(id, state);
    if let Ok(value) = HeaderValue::from_str(&state.config.login_lockout_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

enum BrowserFailure {
    Unauthenticated,
    Forbidden,
}

impl BrowserFailure {
    fn response(self, id: &RequestId) -> Response {
        match self {
            Self::Unauthenticated => unauthenticated(id),
            Self::Forbidden => routes::forbidden(id),
        }
    }
}

fn write_browser(
    state: &AppState,
    headers: &HeaderMap,
    authenticated: bool,
) -> Result<BrowserState, BrowserFailure> {
    let Some(browser) = browser_state(state, headers) else {
        return Err(if authenticated {
            BrowserFailure::Unauthenticated
        } else {
            BrowserFailure::Forbidden
        });
    };
    if browser.session_token().is_some() != authenticated
        || !browser::valid_write(headers, &state.config.cors_allowed_origins, &browser)
    {
        return Err(BrowserFailure::Forbidden);
    }
    Ok(browser)
}

fn issued_cookie(
    state: &AppState,
    issued: &sessions::IssuedSession,
) -> Option<(BrowserState, HeaderValue)> {
    let browser = BrowserState::for_session_until(&issued.token, issued.expires_at);
    let cookies = BrowserCookies::new(state.config.jwt_private_key_pem.as_bytes());
    let cookie = cookies
        .seal(&browser)
        .and_then(|value| browser::browser_cookie(&value, &browser))?;
    Some((browser, cookie))
}

fn issued_response(state: &AppState, id: &RequestId, issued: sessions::IssuedSession) -> Response {
    let Some((browser, cookie)) = issued_cookie(state, &issued) else {
        return routes::unavailable(id);
    };
    response_with_cookie(id, issued, browser, cookie)
}

fn response_with_cookie(
    id: &RequestId,
    issued: sessions::IssuedSession,
    browser: BrowserState,
    cookie: HeaderValue,
) -> Response {
    tracing::info!(request_id = %id.0, user_id = %issued.view.user.id,
        organization_id = ?issued.view.active_organization_id, "Console browser session issued");
    let mut response = Json(SessionResponse {
        session: *issued.view,
        csrf_token: browser.csrf,
    })
    .into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

pub(super) fn valid_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_verification(value: &VerificationRequest) -> bool {
    !value.verification_id.is_empty()
        && value.verification_id.len() <= 128
        && value.code.len() == 6
        && value.code.bytes().all(|c| c.is_ascii_digit())
}

pub(super) async fn read(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    if !browser::read_origin_allowed(&headers, &state.config.cors_allowed_origins) {
        return routes::forbidden(&id);
    }
    if let Some(response) = routes::rate_failure(&state, &id, "console:session:read", true).await {
        return response;
    }
    let Some(browser) = browser_state(&state, &headers) else {
        return unauthenticated(&id);
    };
    let Some(token) = browser.session_token() else {
        return unauthenticated(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match sessions::read(pool, token, organization_management(&state)).await {
        Ok(Some(session)) => Json(SessionResponse {
            session,
            csrf_token: browser.csrf,
        })
        .into_response(),
        Ok(None) => unauthenticated(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn login(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    if let Some(response) = routes::rate_failure(&state, &id, "console:session:login", true).await {
        return response;
    }
    let browser = match write_browser(&state, &headers, false) {
        Ok(b) => b,
        Err(error) => return error.response(&id),
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    if !valid_username(&payload.username)
        || payload.password.is_empty()
        || payload.password.len() > 72
    {
        return routes::invalid(&id, None);
    }
    session_login::authenticate(&state, &id, browser, payload, &headers).await
}

pub(super) async fn verify_login(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<VerificationRequest>, JsonRejection>,
) -> Response {
    verify(state, id, headers, payload, false).await
}

pub(super) async fn verify_step_up(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<VerificationRequest>, JsonRejection>,
) -> Response {
    verify(state, id, headers, payload, true).await
}

async fn verify(
    state: AppState,
    id: RequestId,
    headers: HeaderMap,
    payload: Result<Json<VerificationRequest>, JsonRejection>,
    authenticated: bool,
) -> Response {
    let rate_key = if authenticated {
        "console:session:step-up"
    } else {
        "console:session:verification"
    };
    if let Some(response) = routes::rate_failure(&state, &id, rate_key, true).await {
        return response;
    }
    let browser = match write_browser(&state, &headers, authenticated) {
        Ok(b) => b,
        Err(error) => return error.response(&id),
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    if !valid_verification(&payload) {
        return routes::invalid(&id, None);
    }
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let browser_hash = browser::token_digest(browser.session_token().unwrap_or(&browser.csrf));
    let user_id =
        match verification::subject(pool, &payload.verification_id, &browser_hash, authenticated)
            .await
        {
            Ok(Some(user_id)) => user_id,
            Ok(None) => return unauthenticated(&id),
            Err(_) => return routes::unavailable(&id),
        };
    let principal = format!("console:factor:{}", browser::token_digest(&user_id));
    match state.is_login_locked(&principal).await {
        Ok(true) => return account_locked(&id, &state),
        Err(_) => return routes::unavailable(&id),
        Ok(false) => {}
    }
    let result = verification::redeem(
        pool,
        verification::RedemptionInput {
            id: &payload.verification_id,
            code: &payload.code,
            browser_hash: &browser_hash,
            session_token: browser.session_token(),
        },
        &key,
        &state.config.session_policy,
        organization_management(&state),
    )
    .await;
    match result {
        Ok(Err(error @ (FlowError::InvalidCredentials | FlowError::Locked))) => {
            if state
                .record_login_failure(
                    &principal,
                    state.config.max_failed_login_attempts,
                    state.config.login_lockout_seconds,
                )
                .await
                .is_err()
            {
                return routes::unavailable(&id);
            }
            match state.is_login_locked(&principal).await {
                Ok(true) => account_locked(&id, &state),
                Ok(false) => flow_error(&id, &state, error),
                Err(_) => routes::unavailable(&id),
            }
        }
        Ok(Ok(redemption)) => finish_redemption(&state, &id, pool, &principal, redemption).await,
        Ok(Err(error)) => flow_error(&id, &state, error),
        Err(_) => {
            tracing::error!(request_id = %id.0, "Console verification transaction failed");
            routes::unavailable(&id)
        }
    }
}

async fn finish_redemption(
    state: &AppState,
    id: &RequestId,
    pool: &sqlx::PgPool,
    principal: &str,
    redemption: verification::Redemption,
) -> Response {
    if let Err(error) = state.clear_login_failures(principal).await {
        if let verification::Redemption::Session {
            session,
            attempt_id,
        } = &redemption
        {
            session_login::discard(
                pool,
                id,
                session,
                attempt_id.map(super::login_attempts::Issuance::Mfa),
                session_login::lock_outcome(&error),
            )
            .await;
        }
        return match error {
            crate::state::LoginLockoutError::Locked => account_locked(id, state),
            crate::state::LoginLockoutError::Unavailable => routes::unavailable(id),
        };
    }
    match redemption {
        verification::Redemption::Session {
            session,
            attempt_id,
        } => {
            session_login::issue(
                state,
                id,
                pool,
                session,
                attempt_id.map(super::login_attempts::Issuance::Mfa),
            )
            .await
        }
        verification::Redemption::Proof(proof) => {
            tracing::info!(request_id = %id.0, "Console step-up proof issued");
            Json(json!({"proof": proof, "expires_in": 300})).into_response()
        }
    }
}

pub(super) async fn logout(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = routes::rate_failure(&state, &id, "console:session:logout", true).await
    {
        return response;
    }
    let browser = match write_browser(&state, &headers, true) {
        Ok(b) => b,
        Err(error) => return error.response(&id),
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let Ok(expected) = expected_session(&headers) else {
        return routes::invalid(&id, None);
    };
    match sessions::lifetime::revoke(
        pool,
        browser.session_token().expect("authenticated browser"),
        expected,
    )
    .await
    {
        Ok(sessions::lifetime::Mutation::Applied(())) => {
            tracing::info!(request_id = %id.0, "Console browser session revoked");
            let mut response = StatusCode::NO_CONTENT.into_response();
            response.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_static(
                    "__Host-keylo-session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
                ),
            );
            response
        }
        Ok(sessions::lifetime::Mutation::InvalidSession) => unauthenticated(&id),
        Ok(sessions::lifetime::Mutation::SessionChanged) => session_changed(&id),
        Err(_) => routes::unavailable(&id),
    }
}

/// 只有明确的用户活动请求可以延长空闲截止时间。
pub(super) async fn activity(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<ActivityRequest>, JsonRejection>,
) -> Response {
    if let Some(response) =
        routes::rate_failure(&state, &id, "console:session:activity", true).await
    {
        return response;
    }
    let browser = match write_browser(&state, &headers, true) {
        Ok(browser) => browser,
        Err(error) => return error.response(&id),
    };
    let Ok(Json(_)) = payload else {
        return routes::invalid(&id, None);
    };
    let Ok(expected) = expected_session(&headers) else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match sessions::lifetime::activity(
        pool,
        browser.session_token().expect("authenticated browser"),
        expected,
    )
    .await
    {
        Ok(sessions::lifetime::Mutation::Applied(lifetime)) => Json(lifetime).into_response(),
        Ok(sessions::lifetime::Mutation::InvalidSession) => unauthenticated(&id),
        Ok(sessions::lifetime::Mutation::SessionChanged) => session_changed(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn select_organization(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<OrganizationRequest>, JsonRejection>,
) -> Response {
    if let Some(response) =
        routes::rate_failure(&state, &id, "console:session:organization", true).await
    {
        return response;
    }
    let browser = match write_browser(&state, &headers, true) {
        Ok(b) => b,
        Err(error) => return error.response(&id),
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    if payload.organization_id.is_empty()
        || payload.organization_id.len() > 255
        || payload.organization_id.trim() != payload.organization_id
    {
        return routes::invalid(&id, Some("organization_id"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match sessions::select(
        pool,
        browser.session_token().expect("authenticated browser"),
        &payload.organization_id,
        organization_management(&state),
    )
    .await
    {
        Ok(sessions::Selection::Issued(session)) => issued_response(&state, &id, session),
        Ok(sessions::Selection::InvalidSession) => unauthenticated(&id),
        Ok(sessions::Selection::Forbidden) => routes::forbidden(&id),
        Err(_) => routes::unavailable(&id),
    }
}

#[cfg(test)]
mod tests {
    use super::{valid_username, valid_verification, VerificationRequest};

    #[test]
    fn rejects_ambiguous_login_and_verification_inputs() {
        assert!(valid_username("operator"));
        assert!(!valid_username(" operator"));
        assert!(!valid_username("operator\n"));
        assert!(!valid_username(&"界".repeat(86)));
        let request = |id: &str, code: &str| VerificationRequest {
            verification_id: id.into(),
            code: code.into(),
        };
        assert!(valid_verification(&request("request", "012345")));
        assert!(!valid_verification(&request("", "012345")));
        assert!(!valid_verification(&request("request", "１２３４５６")));
        assert!(!valid_verification(&request("request", "12345")));
    }
}
