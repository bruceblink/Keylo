//! Browser endpoints for creating bindings and selecting platform Principals.

use super::{
    business_request,
    business_write::{self, BusinessScope},
    directory_query::DirectoryQuery,
    platform_workload_create::{self, CreateInput, DOMAIN_READ, WRITE},
    platform_workload_create_input::CreateWorkload,
    platform_workload_create_store as store,
    routes::{self, RequestId},
    sensitive_write::Object,
};
use crate::state::AppState;
use axum::{
    extract::{rejection::JsonRejection, Extension, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Object<CreateWorkload>>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, WRITE).await {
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
    let Some(resource) = payload
        .ok()
        .and_then(|Json(Object(value))| value.validate())
    else {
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
    match platform_workload_create::create(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform workload creation unavailable");
            routes::unavailable(&id)
        }
    }
}

pub(super) async fn candidates(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        Some(WRITE),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !access.permissions.iter().any(|p| p == DOMAIN_READ) {
        return routes::forbidden(&id);
    }
    let query = match DirectoryQuery::parse(query.as_deref(), &[]) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match store::candidates(&mut access.tx, &query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform workload candidates unavailable");
            routes::unavailable(&id)
        }
    }
}
