//! Browser endpoints for a person's currently visible announcement messages.

use super::{
    browser,
    business_request::{self, WriteDecision},
    business_write,
    inbox::{Query, State as InboxState},
    inbox_store, inbox_write, operations,
    routes::{self, RequestId},
    session_routes,
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use sqlx::PgPool;

async fn token(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    write: bool,
) -> Result<String, Box<Response>> {
    if !business_write::enabled(state) {
        return Err(Box::new(super::organization_routes::not_found(id)));
    }
    if !browser::read_origin_allowed(headers, &state.config.cors_allowed_origins) {
        return Err(Box::new(routes::forbidden(id)));
    }
    let rate = if write {
        inbox_write::PERMISSION
    } else {
        "console:inbox:read"
    };
    if let Some(response) = routes::rate_failure(state, id, rate, !write).await {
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

async fn access<'a>(
    state: &'a AppState,
    id: &RequestId,
    token: &str,
    write: bool,
) -> Result<inbox_store::Access<'a>, Box<Response>> {
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(routes::unavailable(id)));
    };
    match inbox_store::authorize(pool, token, write).await {
        Ok(Some(access)) => Ok(access),
        Ok(None) => Err(Box::new(session_routes::unauthenticated(id))),
        Err(_) => Err(Box::new(routes::unavailable(id))),
    }
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let token = match token(&state, &id, &headers, false).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let query = match Query::parse(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    let mut access = match access(&state, &id, &token, false).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    match inbox_store::list(&mut access, &query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => routes::unavailable(&id),
    }
}

fn path_id(path: Result<Path<String>, PathRejection>) -> Option<String> {
    let Path(id) = path.ok()?;
    (!id.is_empty() && !id.chars().any(char::is_control)).then_some(id)
}

pub(super) async fn detail(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let token = match token(&state, &id, &headers, false).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Some(message) = path_id(path) else {
        return routes::invalid(&id, Some("path"));
    };
    if query.is_some() {
        return routes::invalid(&id, Some("query"));
    }
    let mut access = match access(&state, &id, &token, false).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    match inbox_store::get(&mut access, &message).await {
        Ok(Some(message)) => (
            [(
                header::ETAG,
                HeaderValue::from_str(&message.etag()).expect("generated ETag"),
            )],
            Json(message.detail()),
        )
            .into_response(),
        Ok(None) => super::organization_routes::not_found(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<InboxState>, JsonRejection>,
) -> Response {
    let token = match token(&state, &id, &headers, true).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Some(message) = path_id(path) else {
        return routes::invalid(&id, Some("path"));
    };
    if query.is_some() {
        return routes::invalid(&id, Some("query"));
    }
    let headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    if headers.proof.is_some() {
        return routes::invalid(&id, Some("X-Step-Up-Proof"));
    }
    let Ok(Json(input)) = payload else {
        return routes::invalid(&id, None);
    };
    let mut access = match access(&state, &id, &token, true).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let change = inbox_write::Change {
        id: &message,
        state: &input,
        version: headers.version.as_deref().expect("required version"),
        operation: &headers.operation,
        request_id: &id.0,
    };
    match inbox_write::replace(&mut access, &change).await {
        Ok(decision @ WriteDecision::Response(_)) => {
            if access.tx.commit().await.is_err() {
                return routes::unavailable(&id);
            }
            business_request::ordinary_decision_response(decision, &id)
                .unwrap_or_else(|_| routes::unavailable(&id))
        }
        Ok(decision) => {
            let _ = access.tx.rollback().await;
            business_request::ordinary_decision_response(decision, &id)
                .unwrap_or_else(|_| routes::unavailable(&id))
        }
        Err(_) => routes::unavailable(&id),
    }
}

/// Verify visibility before exposing either a successful or a failed receipt.
pub(super) async fn receipt(
    pool: &PgPool,
    token: &str,
    operation: &str,
    id: &RequestId,
) -> Response {
    match read_receipt(pool, token, operation).await {
        Ok(Receipt::InvalidSession) => session_routes::unauthenticated(id),
        Ok(Receipt::Missing) => super::organization_routes::not_found(id),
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

async fn read_receipt(pool: &PgPool, token: &str, operation: &str) -> anyhow::Result<Receipt> {
    let Some(mut access) = inbox_store::authorize(pool, token, false).await? else {
        return Ok(Receipt::InvalidSession);
    };
    let target: Option<String> = sqlx::query_scalar(
        "SELECT target_id FROM console_platform_audit_events
         WHERE operation_id = $1 AND actor_id = $2 AND action = 'inbox.state.replace'",
    )
    .bind(operation)
    .bind(&access.session.user_id)
    .fetch_optional(&mut *access.tx)
    .await?;
    let Some(target) = target else {
        return Ok(Receipt::Missing);
    };
    if inbox_store::get(&mut access, &target).await?.is_none() {
        return Ok(Receipt::Missing);
    }
    let Some(row) =
        operations::read(&mut access.tx, operation, None, &access.session.user_id).await?
    else {
        return Ok(Receipt::Missing);
    };
    if row.permission != inbox_write::PERMISSION {
        return Ok(Receipt::Missing);
    }
    if row.expired {
        return Ok(Receipt::Expired);
    }
    Ok(Receipt::Ready(row.receipt()?))
}
