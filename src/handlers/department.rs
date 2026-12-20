use axum::{
    extract::{Path, Query, State},
    response::Json,
};
use serde_json::json;

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{Claims, CreateDepartmentRequest, DepartmentListQuery, UpdateDepartmentRequest},
    state::AppState,
};

fn require_department_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_department_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    if message.starts_with("organization_manager_")
        || message.starts_with("tenant_context_")
        || message == "organization_not_active"
    {
        return AuthError::Forbidden;
    }
    match message.as_str() {
        "organization_not_found" | "department_not_found" | "department_parent_not_found" => {
            AuthError::NotFound
        }
        "organization_id_required"
        | "department_id_required"
        | "department_code_required"
        | "department_name_required"
        | "department_parent_id_required"
        | "department_parent_self"
        | "department_sort_order_invalid" => AuthError::InvalidRequest(message),
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Department code already exists in this organization".to_string())
        }
        _ => AuthError::DatabaseError(message),
    }
}

fn pagination(query: &DepartmentListQuery) -> (i64, i64) {
    (
        query.limit.unwrap_or(50).clamp(1, 200),
        query.offset.unwrap_or(0).max(0),
    )
}

async fn audit_department_event(
    db: &sqlx::PgPool,
    event_type: &str,
    actor: &str,
    department_id: &str,
    organization_id: &str,
) {
    let detail = format!("department_id={department_id}, organization_id={organization_id}");
    if let Err(error) =
        crate::db::create_audit_log(db, event_type, Some(actor), Some(&detail)).await
    {
        tracing::warn!(event_type, department_id, organization_id, error = %error, "Failed to write department audit log");
    }
}

pub async fn list_platform_departments_handler(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<DepartmentListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_department_db(&state)?;
    let (limit, offset) = pagination(&query);
    let (departments, has_more) =
        crate::db::list_departments_for_platform(db, &organization_id, query.active, limit, offset)
            .await
            .map_err(map_department_error)?;
    Ok(Json(json!({
        "success": true,
        "data": departments,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

pub async fn create_platform_department_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(payload): Json<CreateDepartmentRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_department_db(&state)?;
    let department = crate::db::create_department_for_platform(db, &organization_id, &payload)
        .await
        .map_err(map_department_error)?;
    audit_department_event(
        db,
        "department.created",
        &claims.sub,
        &department.id,
        &department.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": department})))
}

pub async fn update_platform_department_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, department_id)): Path<(String, String)>,
    Json(payload): Json<UpdateDepartmentRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_department_db(&state)?;
    let department =
        crate::db::update_department_for_platform(db, &organization_id, &department_id, &payload)
            .await
            .map_err(map_department_error)?
            .ok_or(AuthError::NotFound)?;
    audit_department_event(
        db,
        "department.updated",
        &claims.sub,
        &department.id,
        &department.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": department})))
}

pub async fn deactivate_platform_department_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, department_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = require_department_db(&state)?;
    let department =
        crate::db::deactivate_department_for_platform(db, &organization_id, &department_id)
            .await
            .map_err(map_department_error)?
            .ok_or(AuthError::NotFound)?;
    audit_department_event(
        db,
        "department.deactivated",
        &claims.sub,
        &department.id,
        &department.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": department})))
}

pub async fn list_organization_departments_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<DepartmentListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_department_db(&state)?;
    let (limit, offset) = pagination(&query);
    let (departments, has_more) = crate::db::list_departments_as_manager(
        db,
        &organization_id,
        &actor.id,
        query.active,
        limit,
        offset,
    )
    .await
    .map_err(map_department_error)?;
    Ok(Json(json!({
        "success": true,
        "data": departments,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

pub async fn create_organization_department_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(payload): Json<CreateDepartmentRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_department_db(&state)?;
    let department =
        crate::db::create_department_as_manager(db, &organization_id, &actor.id, &payload)
            .await
            .map_err(map_department_error)?;
    audit_department_event(
        db,
        "department.created",
        &claims.sub,
        &department.id,
        &department.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": department})))
}

pub async fn update_organization_department_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, department_id)): Path<(String, String)>,
    Json(payload): Json<UpdateDepartmentRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_department_db(&state)?;
    let department = crate::db::update_department_as_manager(
        db,
        &organization_id,
        &actor.id,
        &department_id,
        &payload,
    )
    .await
    .map_err(map_department_error)?
    .ok_or(AuthError::NotFound)?;
    audit_department_event(
        db,
        "department.updated",
        &claims.sub,
        &department.id,
        &department.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": department})))
}

pub async fn deactivate_organization_department_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, department_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = require_department_db(&state)?;
    let department = crate::db::deactivate_department_as_manager(
        db,
        &organization_id,
        &actor.id,
        &department_id,
    )
    .await
    .map_err(map_department_error)?
    .ok_or(AuthError::NotFound)?;
    audit_department_event(
        db,
        "department.deactivated",
        &claims.sub,
        &department.id,
        &department.organization_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": department})))
}
