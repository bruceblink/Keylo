//! Browser endpoints for platform certificate details and revocation.

use super::{
    business_request,
    business_write::{self, BusinessScope},
    organization_routes,
    platform_certificate_revocation::{self, Revocation, RevocationInput},
    platform_certificate_store as store,
    routes::{self, RequestId},
    sensitive_write::Object,
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::HeaderMap,
    response::Response,
    Json,
};

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_control)
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        Some("platform.private_ca.certificates.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let Ok(Path(certificate_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&certificate_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match store::get(&mut access.tx, &certificate_id, false).await {
        Ok(Some(certificate)) => certificate.response(),
        Ok(None) => organization_routes::not_found(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<RevocationInput>>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(
        &state,
        &id,
        &headers,
        "platform.private_ca.certificates.write",
    )
    .await
    {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(certificate_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&certificate_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(Json(Object(payload))) = payload else {
        return routes::invalid(&id, None);
    };
    let Ok(payload) = payload.validate() else {
        return routes::invalid(&id, Some("reason"));
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = Revocation {
        id: &certificate_id,
        input: &payload,
        version: write_headers.version.as_deref().expect("required version"),
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    match platform_certificate_revocation::revoke(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform certificate revocation unavailable");
            routes::unavailable(&id)
        }
    }
}
