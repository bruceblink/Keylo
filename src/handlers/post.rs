use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::json;

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{Claims, CreatePostRequest, PostListQuery, UpdatePostRequest},
    state::AppState,
};

fn require_post_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_post_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    if message.starts_with("organization_manager_")
        || message.starts_with("tenant_context_")
        || message == "organization_not_active"
    {
        return AuthError::Forbidden;
    }
    match message.as_str() {
        "organization_not_found" | "post_not_found" => AuthError::NotFound,
        "organization_id_required"
        | "post_id_required"
        | "post_code_required"
        | "post_name_required"
        | "post_sort_order_invalid" => AuthError::InvalidRequest(message),
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Post code already exists in this organization".to_string())
        }
        _ => AuthError::DatabaseError(message),
    }
}

fn pagination(query: &PostListQuery) -> (i64, i64) {
    (
        query.limit.unwrap_or(50).clamp(1, 200),
        query.offset.unwrap_or(0).max(0),
    )
}

async fn audit_post_event(
    db: &sqlx::PgPool,
    event_type: &str,
    actor: &str,
    post_id: &str,
    organization_id: &str,
) {
    let detail = format!("post_id={post_id}, organization_id={organization_id}");
    if let Err(error) =
        crate::db::create_audit_log(db, event_type, Some(actor), Some(&detail)).await
    {
        tracing::warn!(event_type, post_id, organization_id, error = %error, "Failed to write post audit log");
    }
}

pub async fn list_platform_posts_handler(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<PostListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_post_db(&state)?;
    let (limit, offset) = pagination(&query);
    let (posts, has_more) =
        crate::db::list_posts_for_platform(db, &organization_id, query.active, limit, offset)
            .await
            .map_err(map_post_error)?;
    Ok(Json(json!({
        "success": true,
        "data": posts,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

pub async fn create_platform_post_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(payload): Json<CreatePostRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_post_db(&state)?;
    let post = crate::db::create_post_for_platform(db, &organization_id, &payload)
        .await
        .map_err(map_post_error)?;
    audit_post_event(
        db,
        "post.created",
        &claims.sub,
        &post.id,
        &post.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": post})))
}

pub async fn update_platform_post_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, post_id)): Path<(String, String)>,
    Json(payload): Json<UpdatePostRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_post_db(&state)?;
    let post = crate::db::update_post_for_platform(db, &organization_id, &post_id, &payload)
        .await
        .map_err(map_post_error)?
        .ok_or(AuthError::NotFound)?;
    audit_post_event(
        db,
        "post.updated",
        &claims.sub,
        &post.id,
        &post.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": post})))
}

pub async fn deactivate_platform_post_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, post_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_post_db(&state)?;
    let post = crate::db::deactivate_post_for_platform(db, &organization_id, &post_id)
        .await
        .map_err(map_post_error)?
        .ok_or(AuthError::NotFound)?;
    audit_post_event(
        db,
        "post.deactivated",
        &claims.sub,
        &post.id,
        &post.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": post})))
}

pub async fn list_organization_posts_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<PostListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_post_db(&state)?;
    let (limit, offset) = pagination(&query);
    let (posts, has_more) = crate::db::list_posts_as_manager(
        db,
        &organization_id,
        &actor.id,
        query.active,
        limit,
        offset,
    )
    .await
    .map_err(map_post_error)?;
    Ok(Json(json!({
        "success": true,
        "data": posts,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

pub async fn create_organization_post_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(payload): Json<CreatePostRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_post_db(&state)?;
    let post = crate::db::create_post_as_manager(db, &organization_id, &actor.id, &payload)
        .await
        .map_err(map_post_error)?;
    audit_post_event(
        db,
        "post.created",
        &claims.sub,
        &post.id,
        &post.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": post})))
}

pub async fn update_organization_post_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, post_id)): Path<(String, String)>,
    Json(payload): Json<UpdatePostRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_post_db(&state)?;
    let post =
        crate::db::update_post_as_manager(db, &organization_id, &actor.id, &post_id, &payload)
            .await
            .map_err(map_post_error)?
            .ok_or(AuthError::NotFound)?;
    audit_post_event(
        db,
        "post.updated",
        &claims.sub,
        &post.id,
        &post.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": post})))
}

pub async fn deactivate_organization_post_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, post_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_post_db(&state)?;
    let post = crate::db::deactivate_post_as_manager(db, &organization_id, &actor.id, &post_id)
        .await
        .map_err(map_post_error)?
        .ok_or(AuthError::NotFound)?;
    audit_post_event(
        db,
        "post.deactivated",
        &claims.sub,
        &post.id,
        &post.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": post})))
}
