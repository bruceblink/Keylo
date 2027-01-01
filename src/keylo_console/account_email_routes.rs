//! 本人邮箱请求绑定当前浏览器会话。邮件链接只确认已复验的请求。

use super::{
    account_totp as totp, account_totp_recovery, account_totp_routes as account_routes, browser,
    routes::{self, RequestId},
    session_routes, sessions,
};
use crate::{account_email_mail, db, mail::MailMessage, state::AppState};
use axum::{
    extract::{rejection::JsonRejection, Extension, Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const PROOF_SECONDS: i64 = 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestEmail {
    email: String,
    password: String,
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResendEmail {
    password: String,
    code: Option<String>,
}

#[derive(Serialize)]
struct Pending {
    id: String,
    email: String,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct EmailStatus {
    email: String,
    email_verified: bool,
    recovery_eligible: bool,
    available: bool,
    pending: Option<Pending>,
}

async fn status(state: &AppState, user: &str) -> anyhow::Result<EmailStatus> {
    let pool = state
        .db
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("database unavailable"))?;
    let value = db::account_email::get_account_email(pool, user).await?;
    let pending = value.pending.and_then(|pending| {
        DateTime::from_timestamp(pending.expires_at, 0).map(|expires_at| Pending {
            id: pending.id,
            email: pending.email,
            expires_at,
        })
    });
    Ok(EmailStatus {
        email: value.email,
        email_verified: value.email_verified,
        recovery_eligible: value.recovery_verified,
        available: state.config.account_email_available(),
        pending,
    })
}

fn unavailable(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::SERVICE_UNAVAILABLE,
        "email_unavailable",
        "邮箱服务不可用。",
    )
}

fn conflict(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::CONFLICT,
        "email_request_conflict",
        "邮箱请求已变更，请重新读取。",
    )
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (_, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:email:read",
        false,
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match status(&state, &snapshot.account.id).await {
        Ok(value) => Json(value).into_response(),
        Err(_) => routes::unavailable(&id),
    }
}

/// 密码复验在事务外执行，事务内重新检查会话和账号快照并消费当前验证码。
async fn reauthenticate(
    state: &AppState,
    id: &RequestId,
    token: &str,
    snapshot: &totp::Snapshot,
    password: String,
    code: Option<&str>,
) -> account_routes::BrowserResult<(String, i64)> {
    let unavailable = || Box::new(routes::unavailable(id));
    if !totp::valid_password(&password) || code.is_some_and(|code| !totp::valid_code(code)) {
        return Err(Box::new(routes::invalid(id, None)));
    }
    account_routes::password(state, id, snapshot, password).await?;
    let pool = state.db.as_deref().ok_or_else(unavailable)?;
    let mut tx = totp::transaction(pool).await.map_err(|_| unavailable())?;
    let Some((session, account)) = totp::live(&mut tx, token, snapshot)
        .await
        .map_err(|_| unavailable())?
    else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    let (enabled, _, _) = sessions::factor_policy(&mut tx, &account)
        .await
        .map_err(|_| unavailable())?;
    if enabled {
        let Some(code) = code else {
            return Err(Box::new(routes::forbidden(id)));
        };
        if let Some(response) = account_routes::otp_allowed(state, id, snapshot).await.err() {
            return Err(response);
        }
        let key = state
            .config
            .mfa_secret_key_bytes()
            .map_err(|_| unavailable())?;
        if !account_totp_recovery::consume_totp(&mut tx, &account.id, code, &key)
            .await
            .map_err(|_| unavailable())?
        {
            let principal = format!(
                "console:account:totp:{}",
                browser::token_digest(&account.id)
            );
            if state
                .record_login_failure(&principal, 5, state.config.login_lockout_seconds)
                .await
                .is_err()
            {
                return Err(unavailable());
            }
            return Err(Box::new(routes::forbidden(id)));
        }
    } else if code.is_some() {
        return Err(Box::new(routes::invalid(id, None)));
    }
    let version = sqlx::query_scalar("SELECT credential_version FROM users WHERE id = $1")
        .bind(&account.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok((session.id, version))
}

fn request_id(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}

pub(super) async fn request(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<RequestEmail>, JsonRejection>,
) -> Response {
    let (token, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:email:write",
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
    let email = match db::normalize_account_email(&input.email) {
        Some(email) => email,
        _ => return routes::invalid(&id, Some("email")),
    };
    send(
        &state,
        &id,
        &token,
        &snapshot,
        Operation::Request(email),
        input.password,
        input.code.as_deref(),
    )
    .await
}

pub(super) async fn resend(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    Path(request): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<ResendEmail>, JsonRejection>,
) -> Response {
    let (token, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:email:write",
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
    if !request_id(&request) {
        return routes::invalid(&id, Some("id"));
    }
    send(
        &state,
        &id,
        &token,
        &snapshot,
        Operation::Resend(request),
        input.password,
        input.code.as_deref(),
    )
    .await
}

pub(super) async fn cancel(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    Path(request): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (_, snapshot) = match account_routes::prepare(
        &state,
        &id,
        &headers,
        query.as_deref(),
        "console:account:email:write",
        true,
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    if !request_id(&request) {
        return routes::invalid(&id, Some("id"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match db::account_email::cancel_account_email_request(pool, &snapshot.account.id, &request)
        .await
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => conflict(&id),
        Err(_) => routes::unavailable(&id),
    }
}

/// 新邮箱确认须携带发起请求的同一登录会话和 CSRF 值。
/// 无此会话时仍可由旧链接路径处理，但不能授予新的恢复资格。
pub(crate) async fn confirmation_session(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let browser = session_routes::browser_state(state, headers)?;
    if !browser::valid_write(headers, &state.config.cors_allowed_origins, &browser) {
        return None;
    }
    let token = browser.session_token()?;
    let pool = state.db.as_deref()?;
    totp::snapshot(pool, token).await.ok()??.session_id.into()
}

enum Operation {
    Request(String),
    Resend(String),
}

async fn send(
    state: &AppState,
    id: &RequestId,
    token: &str,
    snapshot: &totp::Snapshot,
    operation: Operation,
    password: String,
    code: Option<&str>,
) -> Response {
    if !state.config.account_email_available() {
        return unavailable(id);
    }
    let address = match &operation {
        Operation::Request(email) => email.clone(),
        Operation::Resend(request) => {
            let Some(pool) = state.db.as_deref() else {
                return routes::unavailable(id);
            };
            match db::account_email::get_account_email(pool, &snapshot.account.id).await {
                Ok(value) => match value.pending.filter(|pending| pending.id == *request) {
                    Some(pending) => pending.email,
                    None => return conflict(id),
                },
                Err(_) => return routes::unavailable(id),
            }
        }
    };
    let rate_key = format!(
        "console:account:email:address:{}",
        browser::token_digest(&address.to_ascii_lowercase())
    );
    if let Some(response) = routes::rate_failure(state, id, &rate_key, false).await {
        return response;
    }
    let (session, version) = match reauthenticate(state, id, token, snapshot, password, code).await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let pool = state.db.as_deref().expect("prepared database");
    let expires = Utc::now().timestamp() + PROOF_SECONDS;
    let user = &snapshot.account.id;
    let result = match operation {
        Operation::Request(email) => {
            db::account_email::issue_account_email_request(
                pool,
                user,
                &email,
                &session,
                version,
                expires,
                state.config.token_expiry_seconds,
            )
            .await
        }
        Operation::Resend(request_id) => {
            db::account_email::resend_account_email_request(
                pool,
                user,
                &request_id,
                &session,
                version,
                expires,
                state.config.token_expiry_seconds,
            )
            .await
        }
    };
    let issued = match result {
        Ok(db::account_email::AccountEmailRequestResult::Issued(value)) => value.verification,
        Ok(db::account_email::AccountEmailRequestResult::Conflict) => return conflict(id),
        Err(_) => return routes::unavailable(id),
    };
    let message = MailMessage::new(
        issued.email,
        "Verify your Keylo email address",
        format!(
            "Open this one-time Keylo email verification link:\n{}\n\nThe link expires soon.",
            account_email_mail::link(state, "/account/email-verification", &issued.token),
        ),
    );
    if account_email_mail::deliver(state, message).await.is_err() {
        if db::revoke_email_verification_token(pool, &issued.id)
            .await
            .is_err()
        {
            tracing::warn!("Failed to revoke undelivered email verification token");
        }
        return unavailable(id);
    }
    match status(state, user).await {
        Ok(value) => (StatusCode::ACCEPTED, Json(value)).into_response(),
        Err(_) => routes::unavailable(id),
    }
}
