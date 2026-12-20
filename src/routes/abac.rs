//! K5 ABAC policy administration routes.
//!
//! The route layer validates the caller's live policy-management permission
//! before delegating to the PostgreSQL repository. Policy JSON and attributes
//! are parsed at the HTTP boundary and audit details never include their values.

use axum::http::StatusCode;
use axum::{
    extract::{Path, State},
    response::Json,
    routing::post,
    Router,
};
use serde::Deserialize;
use serde_json::json;

use crate::abac_policy::{Attributes, EvaluationBudget, Policy};
use crate::db::abac_policy::{
    create_policy_draft, evaluate_published_policy, publish_policy_version, rollback_policy_version,
};
use crate::db::{create_audit_log, user_has_permission};
use crate::models::Claims;
use crate::state::AppState;
use crate::utils::{require_db, ApiResponse};

pub const ABAC_POLICY_VALIDATE_PERMISSION: &str = "abac.policy.validate";
pub const ABAC_POLICY_WRITE_PERMISSION: &str = "abac.policy.write";
pub const ABAC_POLICY_PUBLISH_PERMISSION: &str = "abac.policy.publish";
pub const ABAC_POLICY_ROLLBACK_PERMISSION: &str = "abac.policy.rollback";
pub const ABAC_POLICY_SIMULATE_PERMISSION: &str = "abac.policy.simulate";
pub const ABAC_POLICY_EVALUATE_PERMISSION: &str = "abac.policy.evaluate";

#[derive(Debug, Deserialize)]
struct AttributeRequest {
    attributes: Attributes,
}

pub fn policy_admin_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/abac/policies/validate",
            post(validate_policy_handler),
        )
        .route(
            "/v1/admin/abac/policies/{policy_id}/drafts",
            post(create_policy_draft_handler),
        )
        .route(
            "/v1/admin/abac/policies/{policy_id}/versions/{version}/publish",
            post(publish_policy_version_handler),
        )
        .route(
            "/v1/admin/abac/policies/{policy_id}/versions/{version}/rollback",
            post(rollback_policy_version_handler),
        )
        .route(
            "/v1/admin/abac/policies/{policy_id}/versions/{version}/simulate",
            post(simulate_policy_handler),
        )
        .route(
            "/v1/admin/abac/policies/{policy_id}/evaluate",
            post(evaluate_published_policy_handler),
        )
}

async fn validate_policy_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(policy): Json<Policy>,
) -> ApiResponse {
    require_policy_permission(&state, &claims, ABAC_POLICY_VALIDATE_PERMISSION).await?;
    policy.validate().map_err(|error| {
        error_response(StatusCode::BAD_REQUEST, "invalid_policy", error.to_string())
    })?;
    audit_policy_event(&state, "abac.policy.validated", &claims, &policy.id).await;
    Ok(Json(json!({"success": true, "policy_id": policy.id})))
}

async fn create_policy_draft_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(policy_id): Path<String>,
    Json(policy): Json<Policy>,
) -> ApiResponse {
    require_policy_permission(&state, &claims, ABAC_POLICY_WRITE_PERMISSION).await?;
    if policy.id != policy_id {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "policy_id_mismatch",
            "Policy id must match the path",
        ));
    }
    let version = create_policy_draft(require_db(&state)?, &policy)
        .await
        .map_err(repository_error)?;
    audit_policy_event(&state, "abac.policy.draft_created", &claims, &policy_id).await;
    Ok(Json(
        json!({"success": true, "policy_id": policy_id, "version": version}),
    ))
}

async fn publish_policy_version_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((policy_id, version)): Path<(String, u64)>,
) -> ApiResponse {
    require_policy_permission(&state, &claims, ABAC_POLICY_PUBLISH_PERMISSION).await?;
    publish_policy_version(require_db(&state)?, &policy_id, version)
        .await
        .map_err(repository_error)?;
    audit_policy_event(&state, "abac.policy.published", &claims, &policy_id).await;
    Ok(Json(
        json!({"success": true, "policy_id": policy_id, "version": version}),
    ))
}

async fn rollback_policy_version_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((policy_id, version)): Path<(String, u64)>,
) -> ApiResponse {
    require_policy_permission(&state, &claims, ABAC_POLICY_ROLLBACK_PERMISSION).await?;
    rollback_policy_version(require_db(&state)?, &policy_id, version)
        .await
        .map_err(repository_error)?;
    audit_policy_event(&state, "abac.policy.rolled_back", &claims, &policy_id).await;
    Ok(Json(
        json!({"success": true, "policy_id": policy_id, "version": version}),
    ))
}

async fn simulate_policy_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((policy_id, version)): Path<(String, u64)>,
    Json(request): Json<AttributeRequest>,
) -> ApiResponse {
    require_policy_permission(&state, &claims, ABAC_POLICY_SIMULATE_PERMISSION).await?;
    let policy =
        crate::db::abac_policy::get_policy_version(require_db(&state)?, &policy_id, version)
            .await
            .map_err(repository_error)?;
    let outcome = policy
        .policy
        .evaluate(&request.attributes, EvaluationBudget::default());
    audit_policy_event(&state, "abac.policy.simulated", &claims, &policy_id).await;
    Ok(Json(json!({
        "success": true,
        "policy_id": policy_id,
        "version": version,
        "decision": outcome.decision,
        "reason": outcome.reason,
        "steps_used": outcome.steps_used,
        "explain": outcome.explain,
    })))
}

async fn evaluate_published_policy_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(policy_id): Path<String>,
    Json(request): Json<AttributeRequest>,
) -> ApiResponse {
    require_policy_permission(&state, &claims, ABAC_POLICY_EVALUATE_PERMISSION).await?;
    let (version, outcome) = evaluate_published_policy(
        require_db(&state)?,
        &policy_id,
        &request.attributes,
        EvaluationBudget::default(),
    )
    .await
    .map_err(repository_error)?;
    audit_policy_event(&state, "abac.policy.evaluated", &claims, &policy_id).await;
    Ok(Json(json!({
        "success": true,
        "policy_id": policy_id,
        "version": version,
        "decision": outcome.decision,
        "reason": outcome.reason,
        "steps_used": outcome.steps_used,
        "explain": outcome.explain,
    })))
}

async fn require_policy_permission(
    state: &AppState,
    claims: &Claims,
    permission: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(state)?;
    let Some(user_id) = claims.uid.as_deref() else {
        if claims.has_scope("admin") || claims.has_role("admin") {
            return Ok(());
        }
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "policy_permission_required",
            "A human administrator is required for policy management",
        ));
    };
    let allowed = user_has_permission(db, user_id, permission)
        .await
        .map_err(|_| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "policy_permission_check_failed",
                "Policy permission check failed",
            )
        })?
        || user_has_permission(db, user_id, "admin.full")
            .await
            .map_err(|_| {
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "policy_permission_check_failed",
                    "Policy permission check failed",
                )
            })?;
    if !allowed {
        audit_policy_permission_denied(state, claims, permission).await;
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "policy_permission_required",
            permission,
        ));
    }
    Ok(())
}

async fn audit_policy_event(state: &AppState, event_type: &str, claims: &Claims, policy_id: &str) {
    if let Some(db) = &state.db {
        if let Err(error) = create_audit_log(
            db,
            event_type,
            Some(&claims.sub),
            Some(&format!("policy_id={policy_id}")),
        )
        .await
        {
            tracing::warn!("Failed to write ABAC policy audit log: {error}");
        }
    }
}

async fn audit_policy_permission_denied(state: &AppState, claims: &Claims, permission: &str) {
    if let Some(db) = &state.db {
        let detail = format!("permission={permission}");
        if let Err(error) = create_audit_log(
            db,
            "abac.policy.permission_denied",
            Some(&claims.sub),
            Some(&detail),
        )
        .await
        {
            tracing::warn!("Failed to write ABAC policy denial audit log: {error}");
        }
    }
}

fn repository_error(error: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    let message = error.to_string();
    let status = if message.starts_with("unknown_policy_version")
        || message.starts_with("no_published_policy_version")
    {
        StatusCode::NOT_FOUND
    } else if message.starts_with("invalid_policy_transition")
        || message.starts_with("unsupported_abac_policy_schema_version")
    {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    error_response(status, "policy_repository_error", message)
}

fn error_response(
    status: StatusCode,
    error: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(json!({"success": false, "error": error, "message": message.into()})),
    )
}
