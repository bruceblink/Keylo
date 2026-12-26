//! Browser endpoints for the fixed, typed product parameter catalog.

use super::{
    business_request,
    business_write::{self, BusinessScope},
    organization_pagination::{Page, PageResult},
    parameter_input::{OrganizationParameterUpdate, ParameterKey, PlatformParameterUpdate},
    parameter_store::{self, ParameterLock},
    parameter_write::{self, ParameterChange},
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
use serde_json::Value;

fn not_found(id: &RequestId) -> Response {
    super::organization_routes::not_found(id)
}

fn no_query(query: &Option<String>) -> bool {
    query.as_deref().is_none_or(str::is_empty)
}

fn read_permission(scope: BusinessScope<'_>) -> &'static str {
    match scope {
        BusinessScope::Platform => "platform.parameters.read",
        BusinessScope::Organization(_) => "organization.parameters.read",
    }
}

async fn list(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    query: Option<String>,
) -> Response {
    let mut access =
        match business_write::read_access(state, id, headers, scope, Some(read_permission(scope)))
            .await
        {
            Ok(access) => access,
            Err(response) => return *response,
        };
    let page = match Page::parse(query.as_deref()) {
        Ok(page) => page,
        Err(field) => return routes::invalid(id, Some(field)),
    };
    let values = match scope {
        BusinessScope::Platform => parameter_store::catalog(&mut access.tx, scope)
            .await
            .map(|rows| rows.iter().map(|row| row.view()).collect()),
        BusinessScope::Organization(org) => {
            parameter_store::effective_values(&mut access.tx, org).await
        }
    };
    match values {
        Ok(values) => {
            let total = values.len() as u64;
            let items = values
                .into_iter()
                .skip(page.offset() as usize)
                .take(page.size as usize)
                .collect();
            Json(PageResult {
                items,
                pagination: page.pagination(total),
            })
            .into_response()
        }
        Err(_) => routes::unavailable(id),
    }
}

async fn get(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    key: &str,
    query: Option<String>,
) -> Response {
    let mut access =
        match business_write::read_access(state, id, headers, scope, Some(read_permission(scope)))
            .await
        {
            Ok(access) => access,
            Err(response) => return *response,
        };
    let Some(key) = ParameterKey::parse(key) else {
        return not_found(id);
    };
    if !no_query(&query) {
        return routes::invalid(id, Some("query"));
    }
    match parameter_store::load(&mut access.tx, scope, key, ParameterLock::None).await {
        Ok(Some(row)) => {
            let etag = row.etag(scope.organization_id());
            let mut response = Json(row.view()).into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(&etag).expect("SHA-256 ETag"),
            );
            response
        }
        Ok(None) => not_found(id),
        Err(_) => routes::unavailable(id),
    }
}

enum Update {
    Platform(PlatformParameterUpdate),
    Organization(OrganizationParameterUpdate),
}

impl Update {
    fn parts(&self) -> (&Value, Option<bool>) {
        match self {
            Self::Platform(update) => (&update.value, Some(update.overridable)),
            Self::Organization(update) => (&update.value, None),
        }
    }
}

async fn replace(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    key: &str,
    query: Option<String>,
    payload: Result<Update, JsonRejection>,
) -> Response {
    let permission = match scope {
        BusinessScope::Platform => "platform.parameters.write",
        BusinessScope::Organization(_) => "organization.parameters.write",
    };
    let token = match business_write::browser_token(state, id, headers, permission).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    let Some(key) = ParameterKey::parse(key) else {
        return not_found(id);
    };
    if !no_query(&query) {
        return routes::invalid(id, Some("query"));
    }
    let write_headers = match business_request::write_headers(headers, id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(update) = payload else {
        return routes::invalid(id, None);
    };
    let (value, overridable) = update.parts();
    if !(key.valid(value) || matches!(scope, BusinessScope::Organization(_)) && value.is_null()) {
        return routes::invalid(id, Some("value"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(id);
    };
    let input = ParameterChange {
        scope,
        key,
        value,
        overridable,
        version: write_headers.version.as_deref().expect("required version"),
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    match parameter_write::change(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, state, id, &token, &binding).await
        }
        Err(_) => routes::unavailable(id),
    }
}

pub(super) async fn platform_list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    list(&state, &id, &headers, BusinessScope::Platform, query).await
}

pub(super) async fn platform_get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(key)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    get(&state, &id, &headers, BusinessScope::Platform, &key, query).await
}

pub(super) async fn platform_replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<PlatformParameterUpdate>, JsonRejection>,
) -> Response {
    let Ok(Path(key)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    replace(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        &key,
        query,
        payload.map(|Json(p)| Update::Platform(p)),
    )
    .await
}

pub(super) async fn organization_list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    list(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        query,
    )
    .await
}

pub(super) async fn organization_get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((org, key))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    get(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        &key,
        query,
    )
    .await
}

pub(super) async fn organization_replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<OrganizationParameterUpdate>, JsonRejection>,
) -> Response {
    let Ok(Path((org, key))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    replace(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        &key,
        query,
        payload.map(|Json(p)| Update::Organization(p)),
    )
    .await
}
