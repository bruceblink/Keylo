//! Browser endpoints for platform trust-domain details and status changes.

use super::{
    business_request,
    business_write::{self, BusinessScope},
    organization_routes,
    platform_trust_domain_status::{self, StatusChange, StatusUpdate},
    platform_trust_domain_store as store,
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

fn valid_id(id: &str) -> bool {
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
        Some("platform.private_ca.trust_domains.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let Ok(Path(domain_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&domain_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match store::get(&mut access.tx, &domain_id, false).await {
        Ok(Some(domain)) => domain.response(),
        Ok(None) => organization_routes::not_found(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn disable(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<StatusUpdate>>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(
        &state,
        &id,
        &headers,
        "platform.private_ca.trust_domains.write",
    )
    .await
    {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(domain_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&domain_id) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(Json(Object(update))) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = StatusChange {
        id: &domain_id,
        input: &update,
        version: write_headers.version.as_deref().expect("required version"),
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    match platform_trust_domain_status::change(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform trust domain status unavailable");
            routes::unavailable(&id)
        }
    }
}
