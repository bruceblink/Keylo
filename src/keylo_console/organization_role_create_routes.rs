//! Browser endpoints for the current organization's role delegation catalog.

use super::{
    business_request,
    organization_role_create::{self, CreateInput, PERMISSION},
    organization_role_create_input::{catalog, CreateRole},
    organization_routes, organization_write,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

fn valid_organization(organization: &str) -> bool {
    !organization.is_empty() && !organization.chars().any(char::is_control)
}

pub(super) async fn permissions(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_organization(&organization) {
        return routes::invalid(&id, Some("path"));
    }
    let access = match organization_routes::access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some(PERMISSION),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !access.policy.allows("organization.roles.read") {
        return routes::forbidden(&id);
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    Json(json!({ "permissions": catalog(&access.policy) })).into_response()
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<CreateRole>, JsonRejection>,
) -> Response {
    let token = match organization_write::browser_token(&state, &id, &headers, PERMISSION).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_organization(&organization) {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, false) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(role) = payload.normalize() else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = CreateInput {
        organization: &organization,
        role: &role,
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    match organization_role_create::create(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console organization role creation unavailable");
            routes::unavailable(&id)
        }
    }
}
