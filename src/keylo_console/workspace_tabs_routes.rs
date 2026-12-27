//! Browser endpoints for personal page tabs.

use super::{
    browser, business_request,
    routes::{self, RequestId},
    session_routes, workspace_tabs,
};
use crate::state::AppState;
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};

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
    match workspace_tabs::read(pool, &token).await {
        Ok(Some((tabs, etag))) => (
            [(
                header::ETAG,
                HeaderValue::from_str(&etag).expect("generated ETag"),
            )],
            Json(tabs),
        )
            .into_response(),
        Ok(None) => session_routes::unauthenticated(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<workspace_tabs::Tabs>, JsonRejection>,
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
    let Some(tabs) = payload
        .ok()
        .map(|Json(value)| value)
        .filter(|value| value.valid())
    else {
        return routes::invalid(&id, Some("tabs"));
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = workspace_tabs::Change {
        value: &tabs,
        version: headers.version.as_deref().expect("required version"),
        operation: &headers.operation,
        request_id: &id.0,
    };
    match workspace_tabs::replace(pool, &token, &input).await {
        Ok(Some(decision)) => business_request::ordinary_decision_response(decision, &id)
            .unwrap_or_else(|_| routes::unavailable(&id)),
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
        workspace_tabs::PERMISSION
    } else {
        "console:account:workspace_tabs:read"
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
