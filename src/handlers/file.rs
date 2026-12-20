use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Json, Response},
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    errors::AuthError,
    models::{CreatePlatformFileRequest, PlatformFileListQuery, MAX_PLATFORM_FILE_BYTES},
    state::AppState,
};

fn require_file_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn normalize_file_name(value: &str) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AuthError::InvalidRequest(
            "platform_file_name_required".to_string(),
        ));
    }
    if value.len() > 255
        || value.bytes().any(|byte| byte.is_ascii_control())
        || value.contains('/')
        || value.contains('\\')
        || value.contains('"')
    {
        return Err(AuthError::InvalidRequest(
            "platform_file_name_invalid".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_content_type(value: &str) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 255 || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(AuthError::InvalidRequest(
            "platform_file_content_type_invalid".to_string(),
        ));
    }
    value
        .parse::<mime::Mime>()
        .map_err(|_| AuthError::InvalidRequest("platform_file_content_type_invalid".to_string()))?;
    Ok(value.to_string())
}

fn decode_content(value: &str) -> Result<Vec<u8>, AuthError> {
    if value.starts_with("data:") {
        return Err(AuthError::InvalidRequest(
            "platform_file_content_base64_must_not_include_data_url".to_string(),
        ));
    }
    let content = BASE64.decode(value).map_err(|_| {
        AuthError::InvalidRequest("platform_file_content_base64_invalid".to_string())
    })?;
    if content.is_empty() {
        return Err(AuthError::InvalidRequest(
            "platform_file_content_required".to_string(),
        ));
    }
    if content.len() > MAX_PLATFORM_FILE_BYTES {
        return Err(AuthError::InvalidRequest(
            "platform_file_content_too_large".to_string(),
        ));
    }
    Ok(content)
}

fn map_file_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "platform_file_content_required" => AuthError::InvalidRequest(message),
        _ => AuthError::DatabaseError(message),
    }
}

fn pagination(limit: Option<i64>, offset: Option<i64>) -> (i64, i64) {
    (
        limit.unwrap_or(50).clamp(1, 200),
        offset.unwrap_or(0).max(0),
    )
}

/// List active platform files without returning their content.
pub async fn list_platform_files_handler(
    State(state): State<AppState>,
    Query(query): Query<PlatformFileListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_file_db(&state)?;
    let (limit, offset) = pagination(query.limit, query.offset);
    let (items, has_more) = crate::db::list_platform_files(db, &query, limit, offset)
        .await
        .map_err(map_file_error)?;
    Ok(Json(json!({
        "success": true,
        "data": items,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

/// Return file metadata.  Downloading content requires the explicit content
/// sub-resource so list and metadata responses stay bounded.
pub async fn get_platform_file_handler(
    State(state): State<AppState>,
    Path(file_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_file_db(&state)?;
    let item = crate::db::get_platform_file(db, &file_id)
        .await
        .map_err(map_file_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

/// Import a file through a bounded JSON/base64 request.  The content bytes are
/// persisted in PostgreSQL so the existing backup/restore path retains them.
pub async fn create_platform_file_handler(
    claims: crate::models::Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreatePlatformFileRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let file_name = normalize_file_name(&payload.file_name)?;
    let content_type = normalize_content_type(&payload.content_type)?;
    let content = decode_content(&payload.content_base64)?;
    let sha256 = hex::encode(Sha256::digest(&content));
    let db = require_file_db(&state)?;
    let item = crate::db::create_platform_file(
        db,
        &file_name,
        &content_type,
        &content,
        &sha256,
        Some(&claims.sub),
    )
    .await
    .map_err(map_file_error)?;
    Ok(Json(json!({"success": true, "data": item})))
}

/// Export one file as its original bytes with a safe attachment name.
pub async fn download_platform_file_handler(
    State(state): State<AppState>,
    Path(file_id): Path<String>,
) -> Result<Response, AuthError> {
    let db = require_file_db(&state)?;
    let Some((file, content)) = crate::db::get_platform_file_content(db, &file_id)
        .await
        .map_err(map_file_error)?
    else {
        return Err(AuthError::NotFound);
    };
    if content.len() as i64 != file.size_bytes
        || hex::encode(Sha256::digest(&content)) != file.sha256
    {
        tracing::error!(file_id = %file.id, "Stored platform file checksum or size mismatch");
        return Err(AuthError::InternalServerError(
            "Stored file integrity check failed".to_string(),
        ));
    }
    let disposition_name = urlencoding::encode(&file.file_name);
    let mut response = Body::from(content).into_response();
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&file.content_type).map_err(|_| {
            AuthError::InternalServerError("Invalid stored content type".to_string())
        })?,
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&file.size_bytes.to_string())
            .expect("i64 content length is always a valid header value"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename*=UTF-8''{disposition_name}"))
            .map_err(|_| AuthError::InternalServerError("Invalid stored file name".to_string()))?,
    );
    Ok(response)
}

/// Soft-delete a file.  A deleted object is no longer listable or downloadable.
pub async fn delete_platform_file_handler(
    claims: crate::models::Claims,
    State(state): State<AppState>,
    Path(file_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_file_db(&state)?;
    let item = crate::db::delete_platform_file(db, &file_id, Some(&claims.sub))
        .await
        .map_err(map_file_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

#[cfg(test)]
mod tests {
    use super::{decode_content, normalize_content_type, normalize_file_name};
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    #[test]
    fn file_inputs_reject_paths_and_data_urls() {
        assert!(normalize_file_name("../secret").is_err());
        assert!(normalize_file_name("safe.txt").is_ok());
        assert!(normalize_content_type("text/plain").is_ok());
        assert!(normalize_content_type("text/plain\nX-Leak: y").is_err());
        assert!(decode_content("data:text/plain;base64,SGk=").is_err());
        assert_eq!(decode_content(&BASE64.encode(b"hello")).unwrap(), b"hello");
    }
}
