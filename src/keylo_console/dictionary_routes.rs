//! Browser management endpoints and the two explicitly published read endpoints.

use super::{
    browser, business_request, business_write,
    dictionary::{self, ChangeInput, Dictionary, DictionaryScope},
    organization_pagination::Page,
    routes::{self, RequestId},
};
use crate::{db, state::AppState};
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};

fn not_found(id: &RequestId) -> Response {
    super::organization_routes::not_found(id)
}

fn unavailable(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Console dictionary unavailable");
    routes::unavailable(id)
}

fn no_query(query: &Option<String>) -> bool {
    query.as_deref().is_none_or(str::is_empty)
}

fn etag_response(body: impl serde::Serialize, etag: String) -> Response {
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag).expect("SHA-256 ETag"),
    );
    response
}

fn read_permission(scope: DictionaryScope<'_>) -> &'static str {
    match scope {
        DictionaryScope::Platform => "platform.dictionaries.read",
        DictionaryScope::Organization(_) => "organization.dictionaries.read",
    }
}

async fn list(
    state: AppState,
    id: RequestId,
    headers: HeaderMap,
    scope: DictionaryScope<'_>,
    query: Option<String>,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        scope,
        Some(read_permission(scope)),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let page = match Page::parse(query.as_deref()) {
        Ok(page) => page,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match dictionary::list(&mut access.tx, scope, page).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => unavailable(&id),
    }
}

async fn get(
    state: AppState,
    id: RequestId,
    headers: HeaderMap,
    scope: DictionaryScope<'_>,
    code: &str,
    query: Option<String>,
    published: bool,
) -> Response {
    let permission = (!published).then_some(read_permission(scope));
    let mut access =
        match business_write::read_access(&state, &id, &headers, scope, permission).await {
            Ok(access) => access,
            Err(response) => return *response,
        };
    if !dictionary::valid_code(code) || !no_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    match dictionary::load(&mut access.tx, scope, code).await {
        Ok(Some(row)) if published => match dictionary::public_view(row) {
            Some(body) => Json(body).into_response(),
            None => not_found(&id),
        },
        Ok(Some(row)) => {
            let etag = dictionary::etag(scope, code, row.version);
            etag_response(row.into_dictionary(), etag)
        }
        Ok(None) => not_found(&id),
        Err(_) => unavailable(&id),
    }
}

async fn write(
    state: AppState,
    id: RequestId,
    headers: HeaderMap,
    scope: DictionaryScope<'_>,
    path_code: Option<&str>,
    query: Option<String>,
    payload: Result<Json<Dictionary>, JsonRejection>,
) -> Response {
    let permission = match scope {
        DictionaryScope::Platform => "platform.dictionaries.write",
        DictionaryScope::Organization(_) => "organization.dictionaries.write",
    };
    let token = match business_write::browser_token(&state, &id, &headers, permission).await {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if !no_query(&query) || path_code.is_some_and(|code| !dictionary::valid_code(code)) {
        return routes::invalid(&id, Some("path"));
    }
    let write_headers = match business_request::write_headers(&headers, &id, path_code.is_some()) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    if path_code.is_none() && write_headers.version.is_some() {
        return routes::invalid(&id, Some("If-Match"));
    }
    let Ok(Json(data)) = payload else {
        return routes::invalid(&id, None);
    };
    if !data.valid() || path_code.is_some_and(|code| code != data.code) {
        return routes::invalid(&id, Some("dictionary"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = ChangeInput {
        scope,
        dictionary: &data,
        version: write_headers.version.as_deref(),
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    match dictionary::change(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => unavailable(&id),
    }
}

pub(super) async fn platform_list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    list(state, id, headers, DictionaryScope::Platform, query).await
}

pub(super) async fn platform_get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(code)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    get(
        state,
        id,
        headers,
        DictionaryScope::Platform,
        &code,
        query,
        false,
    )
    .await
}

pub(super) async fn platform_create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Dictionary>, JsonRejection>,
) -> Response {
    write(
        state,
        id,
        headers,
        DictionaryScope::Platform,
        None,
        query,
        payload,
    )
    .await
}

pub(super) async fn platform_replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Dictionary>, JsonRejection>,
) -> Response {
    let Ok(Path(code)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        state,
        id,
        headers,
        DictionaryScope::Platform,
        Some(&code),
        query,
        payload,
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
        state,
        id,
        headers,
        DictionaryScope::Organization(&org),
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
    let Ok(Path((org, code))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    get(
        state,
        id,
        headers,
        DictionaryScope::Organization(&org),
        &code,
        query,
        false,
    )
    .await
}

pub(super) async fn organization_create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Dictionary>, JsonRejection>,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        state,
        id,
        headers,
        DictionaryScope::Organization(&org),
        None,
        query,
        payload,
    )
    .await
}

pub(super) async fn organization_replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<Dictionary>, JsonRejection>,
) -> Response {
    let Ok(Path((org, code))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    write(
        state,
        id,
        headers,
        DictionaryScope::Organization(&org),
        Some(&code),
        query,
        payload,
    )
    .await
}

pub(super) async fn published_get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((org, code))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    get(
        state,
        id,
        headers,
        DictionaryScope::Organization(&org),
        &code,
        query,
        true,
    )
    .await
}

pub(super) async fn public_get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if !business_write::enabled(&state) {
        return not_found(&id);
    }
    if !browser::read_origin_allowed(&headers, &state.config.cors_allowed_origins) {
        return routes::forbidden(&id);
    }
    if let Some(response) =
        routes::rate_failure(&state, &id, "public.dictionaries.read", true).await
    {
        return response;
    }
    let Ok(Path(code)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !dictionary::valid_code(&code) || !no_query(&query) {
        return routes::invalid(&id, Some("path"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    match public_load(pool, &code).await {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => not_found(&id),
        Err(_) => unavailable(&id),
    }
}

async fn public_load(pool: &sqlx::PgPool, code: &str) -> anyhow::Result<Option<serde_json::Value>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let row = dictionary::load(&mut tx, DictionaryScope::Platform, code).await?;
    tx.commit().await?;
    Ok(row.and_then(dictionary::public_view))
}
