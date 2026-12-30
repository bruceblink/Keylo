//! Browser endpoints for organization application lifecycle operations.

use super::{
    application_input::{CreateInput, ReplaceInput, StatusInput},
    application_query::READ,
    application_store as store,
    application_write::{self as write, Change},
    business_request,
    business_write::{self, BusinessScope},
    department_input::valid_id,
    organization_routes,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};

pub(super) async fn detail(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (org, application) = match resource_path(path, query, &id) {
        Ok(path) => path,
        Err(response) => return *response,
    };
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        Some(READ),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !access
        .permissions
        .iter()
        .any(|permission| permission == write::WRITE)
    {
        return routes::forbidden(&id);
    }
    match store::get(&mut access.tx, &org, &application).await {
        Ok(Some(application)) => (
            [(
                header::ETAG,
                HeaderValue::from_str(&application.etag(&org)).expect("generated ETag"),
            )],
            Json(application),
        )
            .into_response(),
        Ok(None) => organization_routes::not_found(&id),
        Err(_) => organization_routes::database_failure(&id),
    }
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<CreateInput>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, write::WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&org) {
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
    let input = match payload.normalize() {
        Ok(input) => input,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    execute(
        &state,
        &id,
        &token,
        &org,
        Change::Create(input),
        &write_headers,
    )
    .await
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<ReplaceInput>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, write::WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let (org, application, write_headers) = match update_headers(path, query, &headers, &id) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    let input = match payload.normalize() {
        Ok(input) => input,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    let change = Change::Replace {
        id: application,
        input,
        version: write_headers.version.clone().expect("required version"),
    };
    execute(&state, &id, &token, &org, change, &write_headers).await
}

pub(super) async fn status(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<StatusInput>, JsonRejection>,
) -> Response {
    let token = match business_write::browser_token(&state, &id, &headers, write::WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let (org, application, write_headers) = match update_headers(path, query, &headers, &id) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, Some("status"));
    };
    let change = Change::Status {
        id: application,
        status: payload.status,
        version: write_headers.version.clone().expect("required version"),
    };
    execute(&state, &id, &token, &org, change, &write_headers).await
}

fn resource_path(
    path: Result<Path<(String, String)>, PathRejection>,
    query: Option<String>,
    id: &RequestId,
) -> Result<(String, String), Box<Response>> {
    let Ok(Path((org, application))) = path else {
        return Err(Box::new(routes::invalid(id, Some("path"))));
    };
    if !valid_id(&org) || !valid_id(&application) {
        return Err(Box::new(routes::invalid(id, Some("path"))));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return Err(Box::new(routes::invalid(id, Some("query"))));
    }
    Ok((org, application))
}

fn update_headers(
    path: Result<Path<(String, String)>, PathRejection>,
    query: Option<String>,
    headers: &HeaderMap,
    id: &RequestId,
) -> Result<(String, String, business_request::WriteHeaders), Box<Response>> {
    let (org, application) = resource_path(path, query, id)?;
    let write_headers = business_request::write_headers(headers, id, true)?;
    Ok((org, application, write_headers))
}

async fn execute(
    state: &AppState,
    id: &RequestId,
    token: &str,
    org: &str,
    change: Change,
    headers: &business_request::WriteHeaders,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    let input = write::Input {
        org,
        change: &change,
        operation: &headers.operation,
        request_id: &id.0,
        proof: headers.proof.as_deref(),
    };
    match write::apply(pool, token, &input).await {
        Ok(decision) => {
            business_request::decision_response(decision, state, id, token, &input.binding()).await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console organization application write unavailable");
            routes::unavailable(id)
        }
    }
}
