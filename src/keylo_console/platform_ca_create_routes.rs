//! Browser endpoints for creating platform trust domains and profile drafts.

use super::{
    business_request, business_write,
    platform_ca_create::{self, CreateInput},
    platform_ca_create_input::{CreateDomain, CreateProfile, CreateResource},
    routes::{self, RequestId},
    sensitive_write::Object,
};
use crate::state::AppState;
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::HeaderMap,
    response::Response,
    Json,
};

pub(super) async fn domain(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<CreateDomain>>, JsonRejection>,
) -> Response {
    let resource = payload
        .ok()
        .and_then(|Json(Object(value))| value.validate())
        .map(CreateResource::Domain);
    create(
        state,
        id,
        query,
        headers,
        resource,
        "platform.private_ca.trust_domains.write",
    )
    .await
}

pub(super) async fn profile(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<CreateProfile>>, JsonRejection>,
) -> Response {
    let resource = payload
        .ok()
        .and_then(|Json(Object(value))| value.validate())
        .map(CreateResource::Profile);
    create(
        state,
        id,
        query,
        headers,
        resource,
        "platform.private_ca.profiles.write",
    )
    .await
}

async fn create(
    state: AppState,
    id: RequestId,
    query: Option<String>,
    headers: HeaderMap,
    resource: Option<CreateResource>,
    permission: &str,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, permission).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write = match business_request::write_headers(&headers, &id, false) {
        Ok(write) => write,
        Err(response) => return *response,
    };
    let Some(resource) = resource else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = CreateInput {
        resource: &resource,
        operation: &write.operation,
        request_id: &id.0,
        proof: write.proof.as_deref(),
    };
    let binding = input.binding();
    match platform_ca_create::create(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform CA creation unavailable");
            routes::unavailable(&id)
        }
    }
}
