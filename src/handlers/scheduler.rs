use axum::{
    extract::{Path, State},
    response::Json,
    Json as AxumJson,
};
use serde_json::json;

use crate::{
    errors::AuthError,
    models::{Claims, EnqueueSchedulerTaskRequest},
    state::AppState,
};

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_scheduler_error(error: anyhow::Error) -> AuthError {
    match error.to_string().as_str() {
        "scheduler_task_type_invalid"
        | "scheduler_idempotency_key_invalid"
        | "scheduler_input_object_required"
        | "scheduler_input_too_large"
        | "scheduler_idempotency_key_required" => AuthError::InvalidRequest(error.to_string()),
        "scheduler_task_unknown"
        | "scheduler_task_disabled"
        | "scheduler_idempotency_conflict"
        | "scheduler_task_not_cancellable" => AuthError::Conflict(error.to_string()),
        _ => AuthError::DatabaseError(error.to_string()),
    }
}

pub async fn list_scheduler_catalog_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let entries = crate::db::list_scheduler_task_catalog(require_db(&state)?)
        .await
        .map_err(map_scheduler_error)?;
    Ok(Json(json!({"success": true, "data": entries})))
}

pub async fn enqueue_scheduler_task_handler(
    claims: Claims,
    State(state): State<AppState>,
    AxumJson(request): AxumJson<EnqueueSchedulerTaskRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    // Recovery requires certificate-write authorization and a live original claim.
    // The generic scheduler endpoint must not bypass that boundary.
    if request.task_type.trim() == crate::db::private_ca_renewal_operations::RECOVERY_TASK_TYPE {
        return Err(AuthError::InvalidRequest(
            "Use the private CA recovery endpoint".into(),
        ));
    }
    let result = crate::db::enqueue_scheduler_task(require_db(&state)?, &request, &claims.sub)
        .await
        .map_err(map_scheduler_error)?;
    Ok(Json(json!({"success": true, "data": result})))
}

pub async fn get_scheduler_task_handler(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let task = crate::db::get_scheduler_task(require_db(&state)?, &task_id)
        .await
        .map_err(map_scheduler_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": task})))
}

pub async fn cancel_scheduler_task_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(task_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let task =
        crate::db::cancel_persisted_scheduler_task(require_db(&state)?, &task_id, &claims.sub)
            .await
            .map_err(map_scheduler_error)?
            .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": task})))
}
