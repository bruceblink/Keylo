//! Organization file management and authorized attachment downloads.

use super::{
    business_request,
    business_write::{self, BusinessReadAccess, BusinessScope},
    directory_query::DirectoryQuery,
    file_delete,
    file_input::FileInput,
    file_store,
    file_write::{self, FileCreate},
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    body::{to_bytes, Body},
    extract::{rejection::PathRejection, Extension, Path, RawQuery, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::error::Error;
use uuid::Uuid;

const MAX_REQUEST_BYTES: usize = 1_468_000;

async fn read_access<'a>(
    state: &'a AppState,
    id: &RequestId,
    headers: &HeaderMap,
    organization: &str,
) -> Result<BusinessReadAccess<'a>, Box<Response>> {
    business_write::read_access(
        state,
        id,
        headers,
        BusinessScope::Organization(organization),
        Some("organization.files.read"),
    )
    .await
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match read_access(&state, &id, &headers, &organization).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let query = match DirectoryQuery::parse(query.as_deref(), &[]) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match file_store::list(&mut access.tx, &organization, &query).await {
        Ok(files) => Json(files).into_response(),
        Err(_) => routes::unavailable(&id),
    }
}

fn valid_file_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, file))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match read_access(&state, &id, &headers, &organization).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !valid_file_id(&file) || query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("path"));
    }
    match file_store::get(&mut access.tx, &organization, &file).await {
        Ok(Some(file)) => {
            let etag = file_store::etag(&organization, &file.id);
            let mut response = Json(file).into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(&etag).expect("file ETag"),
            );
            response
        }
        Ok(None) => super::organization_routes::not_found(&id),
        Err(_) => routes::unavailable(&id),
    }
}

/// Delete an unreferenced file without accepting a request body.
pub(super) async fn delete(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    request: Request,
) -> Response {
    let Ok(Path((organization, file))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let token = match business_write::browser_token(
        &state,
        &id,
        request.headers(),
        "organization.files.delete",
    )
    .await
    {
        Ok(token) => token,
        Err(response) => return *response,
    };
    if !valid_file_id(&file) || query.as_deref().is_some_and(|q| !q.is_empty()) {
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
    let input = file_delete::DeleteFile {
        organization: &organization,
        file: &file,
        version: headers.version.as_deref().expect("required file ETag"),
        operation: &headers.operation,
        request_id: &id.0,
        proof: headers.proof.as_deref(),
    };
    let binding = input.binding();
    match file_delete::delete(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) async fn download(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, file))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match read_access(&state, &id, &headers, &organization).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !access
        .permissions
        .iter()
        .any(|p| p == "organization.files.download")
    {
        return routes::forbidden(&id);
    }
    if !valid_file_id(&file) || query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("path"));
    }
    match file_store::content(&mut access.tx, &organization, &file).await {
        Ok(Some((metadata, content))) if metadata.status == "ready" => {
            attachment(&metadata.name, content)
        }
        Ok(_) => super::organization_routes::not_found(&id),
        Err(_) => routes::unavailable(&id),
    }
}

pub(super) fn attachment(name: &str, content: Vec<u8>) -> Response {
    let length = content.len();
    let encoded = urlencoding::encode(name);
    let mut response = Body::from(content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename*=UTF-8''{encoded}"))
            .expect("percent-encoded file name"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub(super) async fn create(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    request: Request,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let headers = request.headers();
    let token =
        match business_write::browser_token(&state, &id, headers, "organization.files.write").await
        {
            Ok(token) => token,
            Err(response) => return *response,
        };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    // Check current scope and permission before reading the bounded request body.
    match business_write::read_authorize(
        pool,
        &token,
        BusinessScope::Organization(&organization),
        Some("organization.files.write"),
    )
    .await
    {
        Ok(Ok(access)) => drop(access),
        Ok(Err(error)) => return business_write::access_error(&id, error),
        Err(_) => return routes::unavailable(&id),
    }
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let write_headers = match business_request::write_headers(headers, &id, false) {
        Ok(headers) if headers.version.is_none() => headers,
        Ok(_) => return routes::invalid(&id, Some("If-Match")),
        Err(response) => return *response,
    };
    if !json_content_type(headers) {
        return routes::error(
            &id,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "请使用 JSON 请求。",
        );
    }
    let bytes = match to_bytes(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(error)
            if error
                .source()
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>()) =>
        {
            return routes::error(
                &id,
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "请求内容过大。",
            );
        }
        Err(_) => return routes::invalid(&id, None),
    };
    let Some(data) = FileInput::parse(&bytes) else {
        return routes::invalid(&id, Some("file"));
    };
    let input = FileCreate {
        organization: &organization,
        input: &data,
        operation: &write_headers.operation,
        request_id: &id.0,
        proof: write_headers.proof.as_deref(),
    };
    let binding = input.binding();
    match file_write::create(pool, &token, &input, &binding).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &binding).await
        }
        Err(_) => routes::unavailable(&id),
    }
}

fn json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && value
            .to_str()
            .ok()
            .and_then(|v| v.parse::<mime::Mime>().ok())
            .is_some_and(|media| {
                media.type_() == mime::APPLICATION && media.subtype() == mime::JSON
            })
}
