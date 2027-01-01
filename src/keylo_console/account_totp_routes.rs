//! 当前登录人的 TOTP 浏览器接口。凭据只从受保护的会话取得。

use super::{
    account_totp as totp, browser,
    routes::{self, RequestId},
    session_routes,
};
use crate::state::{AppState, LoginLockoutError};
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifyRequest {
    enrollment_id: String,
    code: String,
    recovery_codes: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisableRequest {
    password: String,
    code: String,
}

#[derive(Serialize)]
struct Enabled {
    enabled: bool,
}

pub(super) type BrowserResult<T> = Result<T, Box<Response>>;

fn token(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    write: bool,
) -> BrowserResult<String> {
    if !browser::read_origin_allowed(headers, &state.config.cors_allowed_origins) {
        return Err(Box::new(routes::forbidden(id)));
    }
    let Some(browser) = session_routes::browser_state(state, headers) else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    let Some(token) = browser.session_token() else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    if write && !browser::valid_write(headers, &state.config.cors_allowed_origins, &browser) {
        return Err(Box::new(routes::forbidden(id)));
    }
    Ok(token.to_owned())
}

pub(super) fn respond<T: Serialize>(
    result: anyhow::Result<totp::Outcome<T>>,
    state: &AppState,
    id: &RequestId,
    clear: bool,
) -> Response {
    use totp::Outcome;
    match result {
        Ok(Outcome::Applied(value)) => {
            let mut response = Json(value).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if clear {
                let cookie = format!(
                    "{}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
                    browser::SESSION_COOKIE
                );
                response.headers_mut().insert(
                    header::SET_COOKIE,
                    HeaderValue::from_str(&cookie).expect("valid cookie"),
                );
            }
            response
        }
        Ok(Outcome::InvalidSession) => session_routes::unauthenticated(id),
        Ok(Outcome::Forbidden) => routes::forbidden(id),
        Ok(Outcome::Conflict) => routes::error(
            id,
            StatusCode::CONFLICT,
            "enrollment_conflict",
            "TOTP 状态或登记已变更，请重新读取。",
        ),
        Ok(Outcome::InvalidCode) => invalid_credentials(id),
        Ok(Outcome::Locked) => routes::rate_limited(id, state),
        Ok(Outcome::Expired) => routes::error(
            id,
            StatusCode::GONE,
            "enrollment_expired",
            "登记已过期，请重新开始。",
        ),
        Err(_) => routes::unavailable(id),
    }
}

fn invalid_credentials(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::FORBIDDEN,
        "invalid_credentials",
        "密码或验证码无效。",
    )
}

pub(super) async fn prepare(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    query: Option<&str>,
    rate: &str,
    write: bool,
) -> BrowserResult<(String, totp::Snapshot)> {
    let token = token(state, id, headers, write)?;
    if query.is_some() {
        return Err(Box::new(routes::invalid(id, Some("query"))));
    }
    if let Some(response) =
        routes::rate_failure(state, id, "console:account:totp:global", true).await
    {
        return Err(Box::new(response));
    }
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(routes::unavailable(id)));
    };
    match totp::snapshot(pool, &token).await {
        Ok(Some(snapshot)) => {
            let key = format!("{rate}:{}", browser::token_digest(&snapshot.account.id));
            if let Some(response) = routes::rate_failure(state, id, &key, false).await {
                return Err(Box::new(response));
            }
            Ok((token, snapshot))
        }
        Ok(None) => Err(Box::new(session_routes::unauthenticated(id))),
        Err(_) => Err(Box::new(routes::unavailable(id))),
    }
}

fn lock_error(state: &AppState, id: &RequestId, error: LoginLockoutError) -> Response {
    match error {
        LoginLockoutError::Locked => routes::rate_limited(id, state),
        LoginLockoutError::Unavailable => routes::unavailable(id),
    }
}

/// 密码计算在事务外执行，写事务会重新核对账号版本和密码摘要。
pub(super) async fn password(
    state: &AppState,
    id: &RequestId,
    snapshot: &totp::Snapshot,
    password: String,
) -> BrowserResult<()> {
    let principal = format!(
        "console:password:{}",
        browser::token_digest(&snapshot.account.username)
    );
    match state.is_login_locked(&principal).await {
        Ok(false) => {}
        Ok(true) => return Err(Box::new(routes::rate_limited(id, state))),
        Err(error) => return Err(Box::new(lock_error(state, id, error))),
    }
    let hash = snapshot.account.password_hash.clone();
    let verified = tokio::task::spawn_blocking(move || {
        hash.is_some_and(|hash| bcrypt::verify(password, &hash).unwrap_or(false))
    })
    .await
    .map_err(|_| Box::new(routes::unavailable(id)))?;
    if !verified {
        state
            .record_login_failure(
                &principal,
                state.config.max_failed_login_attempts,
                state.config.login_lockout_seconds,
            )
            .await
            .map_err(|error| Box::new(lock_error(state, id, error)))?;
        let Some(pool) = state.db.as_deref() else {
            return Err(Box::new(routes::unavailable(id)));
        };
        totp::password_failure(pool, snapshot, &id.0)
            .await
            .map_err(|_| Box::new(routes::unavailable(id)))?;
        return Err(Box::new(invalid_credentials(id)));
    }
    state
        .clear_login_failures(&principal)
        .await
        .map_err(|error| Box::new(lock_error(state, id, error)))
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (token, _) = match prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:read",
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
    respond(
        totp::status(
            pool,
            &token,
            state.config.mfa_require_for_admins,
            state.config.mfa_secret_key_bytes().is_ok(),
        )
        .await,
        &state,
        &id,
        false,
    )
}

pub(super) async fn enroll(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<PasswordRequest>, JsonRejection>,
) -> Response {
    let (token, snapshot) = match prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:enroll",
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
    if !totp::valid_password(&input.password) {
        return routes::invalid(&id, Some("password"));
    }
    if let Err(response) = password(&state, &id, &snapshot, input.password).await {
        return *response;
    }
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    respond(
        totp::enroll(pool, &token, &snapshot, &key, &id.0).await,
        &state,
        &id,
        false,
    )
}

pub(super) async fn verify(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<VerifyRequest>, JsonRejection>,
) -> Response {
    let (token, snapshot) = match prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:verify",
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
    if input.recovery_codes != Some(true) {
        return routes::error(
            &id,
            StatusCode::CONFLICT,
            "client_upgrade_required",
            "请升级客户端后再启用 TOTP。",
        );
    }
    if !totp::valid_code(&input.code) || !totp::valid_enrollment_id(&input.enrollment_id) {
        return routes::invalid(&id, None);
    }
    if let Err(response) = otp_allowed(&state, &id, &snapshot).await {
        return *response;
    }
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let result = totp::verify(
        pool,
        &token,
        &snapshot,
        &input.enrollment_id,
        &input.code,
        &key,
        &id.0,
    )
    .await;
    match result {
        Ok(totp::Outcome::Applied(recovery_codes)) => {
            #[derive(Serialize)]
            struct Verified {
                enabled: bool,
                recovery_codes: Vec<String>,
            }
            respond(
                Ok(totp::Outcome::Applied(Verified {
                    enabled: true,
                    recovery_codes,
                })),
                &state,
                &id,
                true,
            )
        }
        other => {
            finish_verification(
                &state,
                &id,
                &snapshot,
                other.map(|outcome| match outcome {
                    totp::Outcome::InvalidSession => totp::Outcome::InvalidSession,
                    totp::Outcome::Forbidden => totp::Outcome::Forbidden,
                    totp::Outcome::Conflict => totp::Outcome::Conflict,
                    totp::Outcome::InvalidCode => totp::Outcome::InvalidCode,
                    totp::Outcome::Locked => totp::Outcome::Locked,
                    totp::Outcome::Expired => totp::Outcome::Expired,
                    totp::Outcome::Applied(_) => unreachable!(),
                }),
                true,
            )
            .await
        }
    }
}

pub(super) async fn disable(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<DisableRequest>, JsonRejection>,
) -> Response {
    let (token, snapshot) = match prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:totp:disable",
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
    if let Err(response) = password(&state, &id, &snapshot, input.password).await {
        return *response;
    }
    if let Err(response) = otp_allowed(&state, &id, &snapshot).await {
        return *response;
    }
    let Ok(key) = state.config.mfa_secret_key_bytes() else {
        return routes::unavailable(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let result = totp::disable(
        pool,
        &token,
        &snapshot,
        &input.code,
        &key,
        state.config.mfa_require_for_admins,
        &id.0,
    )
    .await;
    finish_verification(&state, &id, &snapshot, result, false).await
}

pub(super) async fn otp_allowed(
    state: &AppState,
    id: &RequestId,
    snapshot: &totp::Snapshot,
) -> BrowserResult<()> {
    let principal = format!(
        "console:account:totp:{}",
        browser::token_digest(&snapshot.account.id)
    );
    match state.is_login_locked(&principal).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(Box::new(routes::rate_limited(id, state))),
        Err(error) => Err(Box::new(lock_error(state, id, error))),
    }
}

async fn finish_verification(
    state: &AppState,
    id: &RequestId,
    snapshot: &totp::Snapshot,
    result: anyhow::Result<totp::Outcome<()>>,
    enabled: bool,
) -> Response {
    let principal = format!(
        "console:account:totp:{}",
        browser::token_digest(&snapshot.account.id)
    );
    if matches!(
        result,
        Ok(totp::Outcome::InvalidCode | totp::Outcome::Locked)
    ) {
        if let Err(error) = state
            .record_login_failure(&principal, 5, state.config.login_lockout_seconds)
            .await
        {
            return lock_error(state, id, error);
        }
    }
    match result {
        Ok(totp::Outcome::Applied(())) => {
            // 已提交的因子变更必须返回成功。限流计数清理失败不改变事务结果。
            let _ = state.clear_login_failures(&principal).await;
            respond(
                Ok(totp::Outcome::Applied(Enabled { enabled })),
                state,
                id,
                true,
            )
        }
        other => respond(
            other.map(|outcome| match outcome {
                totp::Outcome::Applied(()) => totp::Outcome::Applied(Enabled { enabled }),
                totp::Outcome::InvalidSession => totp::Outcome::InvalidSession,
                totp::Outcome::Forbidden => totp::Outcome::Forbidden,
                totp::Outcome::Conflict => totp::Outcome::Conflict,
                totp::Outcome::InvalidCode => totp::Outcome::InvalidCode,
                totp::Outcome::Locked => totp::Outcome::Locked,
                totp::Outcome::Expired => totp::Outcome::Expired,
            }),
            state,
            id,
            false,
        ),
    }
}
