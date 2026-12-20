use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::json;

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{Claims, ConfigEntryListQuery, CreateConfigEntryRequest, UpdateConfigEntryRequest},
    state::AppState,
};

fn require_config_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_config_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "config_entry_key_required"
        | "config_entry_name_required"
        | "config_entry_value_required"
        | "config_entry_secret_ref_required"
        | "config_entry_sensitive_value_forbidden"
        | "config_entry_secret_ref_forbidden"
        | "config_entry_sensitive_allowed_values_invalid"
        | "config_entry_allowed_value_required"
        | "config_entry_allowed_values_invalid"
        | "config_entry_allowed_values_duplicate"
        | "config_entry_value_not_allowed" => AuthError::InvalidRequest(message),
        "config_entry_version_conflict" | "config_entry_immutable" => AuthError::Conflict(message),
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Configuration key already exists in the global scope".to_string())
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

pub async fn list_config_entries_handler(
    State(state): State<AppState>,
    Query(query): Query<ConfigEntryListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    let (limit, offset) = pagination(query.limit, query.offset);
    let (items, has_more) = crate::db::list_config_entries_for_platform(db, &query, limit, offset)
        .await
        .map_err(map_config_error)?;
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

pub async fn get_config_entry_handler(
    State(state): State<AppState>,
    Path(key): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    let item = crate::db::get_config_entry_for_platform(db, &key)
        .await
        .map_err(map_config_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn create_config_entry_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateConfigEntryRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    let item =
        crate::db::create_config_entry_for_platform_with_actor(db, &payload, Some(&claims.sub))
            .await
            .map_err(map_config_error)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn update_config_entry_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(key): Path<String>,
    Json(payload): Json<UpdateConfigEntryRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    let item = crate::db::update_config_entry_for_platform_with_actor(
        db,
        &key,
        &payload,
        Some(&claims.sub),
    )
    .await
    .map_err(map_config_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn deactivate_config_entry_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(key): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    let item =
        crate::db::deactivate_config_entry_for_platform_with_actor(db, &key, Some(&claims.sub))
            .await
            .map_err(map_config_error)?
            .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn delete_config_entry_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(key): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    let item = crate::db::delete_config_entry_for_platform_with_actor(db, &key, Some(&claims.sub))
        .await
        .map_err(map_config_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn refresh_config_cache_handler(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_config_db(&state)?;
    crate::db::refresh_config_entry_cache_for_platform(db, Some(&claims.sub))
        .await
        .map_err(map_config_error)?;
    Ok(Json(json!({
        "success": true,
        "data": {"refreshed": true}
    })))
}
