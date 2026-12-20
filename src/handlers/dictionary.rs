use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::json;

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{
        Claims, CreateDictionaryDataRequest, CreateDictionaryTypeRequest, DictionaryDataListQuery,
        DictionaryTypeListQuery, UpdateDictionaryDataRequest, UpdateDictionaryTypeRequest,
    },
    state::AppState,
};

fn require_dictionary_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_dictionary_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "dictionary_type_not_found"
        | "dictionary_type_id_required"
        | "dictionary_data_not_found"
        | "dictionary_data_id_required" => AuthError::NotFound,
        "dictionary_type_has_data" | "dictionary_version_conflict" => AuthError::Conflict(message),
        "dictionary_type_code_required"
        | "dictionary_type_name_required"
        | "dictionary_type_label_required"
        | "dictionary_type_status_required"
        | "dictionary_type_status_invalid"
        | "dictionary_data_code_required"
        | "dictionary_data_name_required"
        | "dictionary_data_label_required"
        | "dictionary_data_value_required"
        | "dictionary_data_status_required"
        | "dictionary_data_status_invalid"
        | "dictionary_sort_order_invalid" => AuthError::InvalidRequest(message),
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Dictionary code already exists in the global scope".to_string())
        }
        _ => AuthError::DatabaseError(message),
    }
}

fn pagination(limit: Option<i64>, offset: Option<i64>) -> (i64, i64) {
    (
        limit.unwrap_or(50).clamp(1, 200),
        offset.unwrap_or(0).max(0),
    )
}

async fn audit_dictionary_event(db: &sqlx::PgPool, event_type: &str, actor: &str, detail: &str) {
    if let Err(error) =
        crate::db::create_audit_log_in_global_scope(db, event_type, Some(actor), Some(detail)).await
    {
        tracing::warn!(event_type, error = %error, "Failed to write dictionary audit log");
    }
}

pub async fn list_dictionary_types_handler(
    State(state): State<AppState>,
    Query(query): Query<DictionaryTypeListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let (limit, offset) = pagination(query.limit, query.offset);
    let (items, has_more) =
        crate::db::list_dictionary_types_for_platform(db, &query, limit, offset)
            .await
            .map_err(map_dictionary_error)?;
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

pub async fn get_dictionary_type_handler(
    State(state): State<AppState>,
    Path(type_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::get_dictionary_type_for_platform(db, &type_id)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn create_dictionary_type_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateDictionaryTypeRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::create_dictionary_type_for_platform(db, &payload)
        .await
        .map_err(map_dictionary_error)?;
    audit_dictionary_event(
        db,
        "dictionary.type.created",
        &claims.sub,
        &format!("dictionary_type_id={}, code={}", item.id, item.code),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn update_dictionary_type_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(type_id): Path<String>,
    Json(payload): Json<UpdateDictionaryTypeRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::update_dictionary_type_for_platform(db, &type_id, &payload)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    audit_dictionary_event(
        db,
        "dictionary.type.updated",
        &claims.sub,
        &format!("dictionary_type_id={}, code={}", item.id, item.code),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn deactivate_dictionary_type_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(type_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::deactivate_dictionary_type_for_platform(db, &type_id)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    audit_dictionary_event(
        db,
        "dictionary.type.deactivated",
        &claims.sub,
        &format!("dictionary_type_id={}", item.id),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn delete_dictionary_type_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(type_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::delete_dictionary_type_for_platform(db, &type_id)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    audit_dictionary_event(
        db,
        "dictionary.type.deleted",
        &claims.sub,
        &format!("dictionary_type_id={}", item.id),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn list_dictionary_data_handler(
    State(state): State<AppState>,
    Query(query): Query<DictionaryDataListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let (limit, offset) = pagination(query.limit, query.offset);
    let (items, has_more) = crate::db::list_dictionary_data_for_platform(db, &query, limit, offset)
        .await
        .map_err(map_dictionary_error)?;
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

pub async fn get_dictionary_data_handler(
    State(state): State<AppState>,
    Path(data_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::get_dictionary_data_for_platform(db, &data_id)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn create_dictionary_data_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateDictionaryDataRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::create_dictionary_data_for_platform(db, &payload)
        .await
        .map_err(map_dictionary_error)?;
    audit_dictionary_event(
        db,
        "dictionary.data.created",
        &claims.sub,
        &format!(
            "dictionary_data_id={}, dictionary_type_id={}",
            item.id, item.dictionary_type_id
        ),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn update_dictionary_data_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(data_id): Path<String>,
    Json(payload): Json<UpdateDictionaryDataRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::update_dictionary_data_for_platform(db, &data_id, &payload)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    audit_dictionary_event(
        db,
        "dictionary.data.updated",
        &claims.sub,
        &format!(
            "dictionary_data_id={}, dictionary_type_id={}",
            item.id, item.dictionary_type_id
        ),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn deactivate_dictionary_data_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(data_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::deactivate_dictionary_data_for_platform(db, &data_id)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    audit_dictionary_event(
        db,
        "dictionary.data.deactivated",
        &claims.sub,
        &format!(
            "dictionary_data_id={}, dictionary_type_id={}",
            item.id, item.dictionary_type_id
        ),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn delete_dictionary_data_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(data_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    let item = crate::db::delete_dictionary_data_for_platform(db, &data_id)
        .await
        .map_err(map_dictionary_error)?
        .ok_or(AuthError::NotFound)?;
    audit_dictionary_event(
        db,
        "dictionary.data.deleted",
        &claims.sub,
        &format!(
            "dictionary_data_id={}, dictionary_type_id={}",
            item.id, item.dictionary_type_id
        ),
    )
    .await;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn refresh_dictionary_cache_handler(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_dictionary_db(&state)?;
    crate::db::refresh_dictionary_cache();
    audit_dictionary_event(
        db,
        "dictionary.cache.refreshed",
        &claims.sub,
        "scope=global",
    )
    .await;
    Ok(Json(json!({"success": true, "data": {"refreshed": true}})))
}
