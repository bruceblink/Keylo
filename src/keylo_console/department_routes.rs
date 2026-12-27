//! Browser endpoints for the current organization's departments.

use super::{
    business_request,
    department_input::{valid_id, DepartmentInput, DepartmentQuery, StatusInput},
    department_store as store,
    department_write::{self as write, Change},
    organization_routes, organization_write,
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

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&org) {
        return routes::invalid(&id, Some("path"));
    }
    let mut access =
        match organization_routes::access(&state, &id, &headers, Some(&org), Some(write::READ))
            .await
        {
            Ok(access) => access,
            Err(response) => return *response,
        };
    let query = match DepartmentQuery::parse(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match store::list(&mut access.tx, &org, &query).await {
        Ok(items) => Json(items).into_response(),
        Err(_) => organization_routes::database_failure(&id),
    }
}

pub(super) async fn detail(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((org, department))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_id(&org) || !valid_id(&department) {
        return routes::invalid(&id, Some("path"));
    }
    let mut access =
        match organization_routes::access(&state, &id, &headers, Some(&org), Some(write::READ))
            .await
        {
            Ok(access) => access,
            Err(response) => return *response,
        };
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match store::get(&mut access.tx, &org, &department).await {
        Ok(Some(department)) => (
            [(
                header::ETAG,
                HeaderValue::from_str(&department.etag(&org)).expect("generated ETag"),
            )],
            Json(department),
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
    payload: Result<Json<DepartmentInput>, JsonRejection>,
) -> Response {
    let token = match organization_write::browser_token(&state, &id, &headers, write::WRITE).await {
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
    let Some(input) = payload.ok().and_then(|Json(input)| input.normalize()) else {
        return routes::invalid(&id, None);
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
    payload: Result<Json<DepartmentInput>, JsonRejection>,
) -> Response {
    let token = match organization_write::browser_token(&state, &id, &headers, write::WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let (org, department, write_headers) = match update_headers(path, query, &headers, &id) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Some(input) = payload.ok().and_then(|Json(input)| input.normalize()) else {
        return routes::invalid(&id, None);
    };
    let change = Change::Replace {
        id: department,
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
    let token = match organization_write::browser_token(&state, &id, &headers, write::WRITE).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let (org, department, write_headers) = match update_headers(path, query, &headers, &id) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Ok(Json(input)) = payload else {
        return routes::invalid(&id, None);
    };
    let change = Change::Status {
        id: department,
        status: input.status,
        version: write_headers.version.clone().expect("required version"),
    };
    execute(&state, &id, &token, &org, change, &write_headers).await
}

fn update_headers(
    path: Result<Path<(String, String)>, PathRejection>,
    query: Option<String>,
    headers: &HeaderMap,
    id: &RequestId,
) -> Result<(String, String, business_request::WriteHeaders), Box<Response>> {
    let Ok(Path((org, department))) = path else {
        return Err(Box::new(routes::invalid(id, Some("path"))));
    };
    if !valid_id(&org) || !valid_id(&department) {
        return Err(Box::new(routes::invalid(id, Some("path"))));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return Err(Box::new(routes::invalid(id, Some("query"))));
    }
    let write_headers = business_request::write_headers(headers, id, true)?;
    Ok((org, department, write_headers))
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
            tracing::warn!(request_id = %id.0, "Console organization department write unavailable");
            routes::unavailable(id)
        }
    }
}
