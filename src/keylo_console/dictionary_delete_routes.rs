//! Browser endpoints for deleting disabled dictionaries.

use super::{
    business_request,
    business_write::BusinessScope,
    dictionary, dictionary_delete,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    body::to_bytes,
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::Request,
    response::Response,
};

async fn delete(
    state: AppState,
    id: RequestId,
    scope: BusinessScope<'_>,
    code: &str,
    query: Option<String>,
    request: Request<axum::body::Body>,
) -> Response {
    let permission = match scope {
        BusinessScope::Platform => "platform.dictionaries.delete",
        BusinessScope::Organization(_) => "organization.dictionaries.delete",
    };
    let token = match super::business_write::browser_token(
        &state,
        &id,
        request.headers(),
        permission,
    )
    .await
    {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if !dictionary::valid_code(code) || query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("path"));
    }
    let headers = match business_request::write_headers(request.headers(), &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    if !matches!(to_bytes(request.into_body(), 0).await, Ok(bytes) if bytes.is_empty()) {
        return routes::invalid(&id, Some("body"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = dictionary_delete::DeleteDictionary {
        scope,
        code,
        version: headers
            .version
            .as_deref()
            .expect("required dictionary ETag"),
        operation: &headers.operation,
        request_id: &id.0,
        proof: headers.proof.as_deref(),
    };
    let binding = input.binding();
    match dictionary_delete::delete(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn platform(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    request: Request<axum::body::Body>,
) -> Response {
    let Ok(Path(code)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    delete(state, id, BusinessScope::Platform, &code, query, request).await
}

pub(super) async fn organization(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    request: Request<axum::body::Body>,
) -> Response {
    let Ok(Path((org, code))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    delete(
        state,
        id,
        BusinessScope::Organization(&org),
        &code,
        query,
        request,
    )
    .await
}
