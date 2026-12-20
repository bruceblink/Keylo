use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::json;

use crate::{errors::AuthError, models::*, state::AppState};

fn require_notice_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_notice_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "notice_id_required"
        | "notice_title_required"
        | "notice_content_required"
        | "notice_publish_at_invalid"
        | "notice_title_too_long"
        | "notice_content_too_long"
        | "notice_title_contains_control_character"
        | "notice_content_contains_control_character"
        | "user_scope_user_required" => AuthError::InvalidRequest(message),
        "notice_version_conflict" | "notice_archived" | "notice_publish_requires_draft" => {
            AuthError::Conflict(message)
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

fn current_user_id(claims: &Claims) -> Result<&str, AuthError> {
    if claims.principal_type.as_deref() != Some("user") {
        return Err(AuthError::Unauthorized);
    }
    claims
        .uid
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(AuthError::InvalidToken)
}

pub async fn list_notices_handler(
    State(state): State<AppState>,
    Query(query): Query<NoticeListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let (limit, offset) = pagination(query.limit, query.offset);
    let (items, has_more) = crate::db::list_notices_for_platform(db, &query, limit, offset)
        .await
        .map_err(map_notice_error)?;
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

pub async fn get_notice_handler(
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let item = crate::db::get_notice_for_platform(db, &notice_id)
        .await
        .map_err(map_notice_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn create_notice_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateNoticeRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let item = crate::db::create_notice_for_platform_with_actor(db, &payload, Some(&claims.sub))
        .await
        .map_err(map_notice_error)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn update_notice_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
    Json(payload): Json<UpdateNoticeRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let item = crate::db::update_notice_for_platform_with_actor(
        db,
        &notice_id,
        &payload,
        Some(&claims.sub),
    )
    .await
    .map_err(map_notice_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn publish_notice_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
    payload: Option<Json<PublishNoticeRequest>>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let payload = payload.map(|Json(payload)| payload).unwrap_or_default();
    let item = crate::db::publish_notice_for_platform_with_actor(
        db,
        &notice_id,
        &payload,
        Some(&claims.sub),
    )
    .await
    .map_err(map_notice_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn archive_notice_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let item = crate::db::archive_notice_for_platform_with_actor(db, &notice_id, Some(&claims.sub))
        .await
        .map_err(map_notice_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn delete_notice_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let item = crate::db::delete_notice_for_platform_with_actor(db, &notice_id, Some(&claims.sub))
        .await
        .map_err(map_notice_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn list_user_notifications_handler(
    claims: Claims,
    State(state): State<AppState>,
    Query(query): Query<UserNotificationListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let user_id = current_user_id(&claims)?;
    let (limit, offset) = pagination(query.limit, query.offset);
    let (items, has_more) = crate::db::list_user_notifications(db, user_id, &query, limit, offset)
        .await
        .map_err(map_notice_error)?;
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

pub async fn get_user_notification_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let user_id = current_user_id(&claims)?;
    let item = crate::db::get_user_notification(db, user_id, &notice_id)
        .await
        .map_err(map_notice_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": item})))
}

pub async fn mark_user_notification_read_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(notice_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_notice_db(&state)?;
    let user_id = current_user_id(&claims)?;
    let item = crate::db::mark_user_notification_read(db, user_id, &notice_id)
        .await
        .map_err(map_notice_error)?
        .ok_or(AuthError::NotFound)?;
    if let Err(error) = crate::db::create_audit_log(
        db,
        "notification.read",
        Some(&claims.sub),
        Some(&format!("notice_id={}", item.notice_id)),
    )
    .await
    {
        tracing::warn!(error = %error, "Failed to write notification read audit");
    }
    Ok(Json(json!({"success": true, "data": item})))
}
