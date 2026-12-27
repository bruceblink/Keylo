//! Browser endpoints for the current account's profile and its operation receipts.

use super::{
    browser, business_request, operations, personal_profile as profile,
    routes::{self, RequestId},
    session_routes, sessions,
};
use crate::{db, state::AppState};
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use sqlx::PgPool;

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let token = match browser_token(&state, &id, &headers, false).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if query.is_some() {
        return routes::invalid(&id, Some("query"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match read(pool, &token).await {
        Ok(Some(profile)) => (
            [(
                header::ETAG,
                HeaderValue::from_str(&profile.etag()).expect("generated ETag"),
            )],
            Json(profile),
        )
            .into_response(),
        Ok(None) => session_routes::unauthenticated(&id),
        Err(_) => routes::unavailable(&id),
    }
}

async fn read(pool: &PgPool, token: &str) -> anyhow::Result<Option<profile::Profile>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(None);
    };
    let result = profile::load(&mut tx, &session.user_id).await?;
    tx.commit().await?;
    Ok(Some(result))
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<profile::ProfileUpdate>, JsonRejection>,
) -> Response {
    let token = match browser_token(&state, &id, &headers, true).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if query.is_some() {
        return routes::invalid(&id, Some("query"));
    }
    let headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Some(update) = payload.ok().and_then(|Json(value)| value.normalize()) else {
        return routes::invalid(&id, Some("display_name"));
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = profile::Change {
        update: &update,
        version: headers.version.as_deref().expect("required version"),
        operation: &headers.operation,
        request_id: &id.0,
        proof: headers.proof.as_deref(),
    };
    match profile::replace(pool, &token, &input).await {
        Ok(Some((decision, user))) => {
            business_request::decision_response_lazy(decision, &state, &id, &token, || {
                input.binding(&user)
            })
            .await
        }
        Ok(None) => session_routes::unauthenticated(&id),
        Err(_) => routes::unavailable(&id),
    }
}

async fn browser_token(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    write: bool,
) -> Result<String, Box<Response>> {
    if !browser::read_origin_allowed(headers, &state.config.cors_allowed_origins) {
        return Err(Box::new(routes::forbidden(id)));
    }
    let rate_key = if write {
        profile::PERMISSION
    } else {
        "console:account:profile:read"
    };
    if let Some(response) = routes::rate_failure(state, id, rate_key, !write).await {
        return Err(Box::new(response));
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

/// Personal receipts are visible only to their current, active session owner.
pub(super) async fn receipt(
    pool: &PgPool,
    token: &str,
    operation: &str,
    id: &RequestId,
) -> Response {
    receipt_for(pool, token, operation, id, profile::PERMISSION).await
}

/// Read a personal operation only when its permission matches the requested resource.
pub(super) async fn receipt_for(
    pool: &PgPool,
    token: &str,
    operation: &str,
    id: &RequestId,
    permission: &str,
) -> Response {
    match read_receipt(pool, token, operation, permission).await {
        Ok(Receipt::InvalidSession) => session_routes::unauthenticated(id),
        Ok(Receipt::Missing) => routes::error(
            id,
            StatusCode::NOT_FOUND,
            "not_found",
            "资源不存在或不可见。",
        ),
        Ok(Receipt::Expired) => routes::error(
            id,
            StatusCode::GONE,
            "operation_expired",
            "操作回执已过期。",
        ),
        Ok(Receipt::Ready(value)) => Json(value).into_response(),
        Err(_) => routes::unavailable(id),
    }
}

enum Receipt {
    InvalidSession,
    Missing,
    Expired,
    Ready(serde_json::Value),
}

async fn read_receipt(
    pool: &PgPool,
    token: &str,
    operation: &str,
    permission: &str,
) -> anyhow::Result<Receipt> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(Receipt::InvalidSession);
    };
    let Some(row) = operations::read(&mut tx, operation, None, &session.user_id).await? else {
        return Ok(Receipt::Missing);
    };
    if row.permission != permission {
        return Ok(Receipt::Missing);
    }
    if row.expired {
        return Ok(Receipt::Expired);
    }
    Ok(Receipt::Ready(row.receipt()?))
}
