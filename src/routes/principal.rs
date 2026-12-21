use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
    routing::{delete, get, post},
    Router,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    errors::AuthError,
    models::{
        AssignRoleRequest, AuthorizationAuditLogListQuery, Claims,
        CleanupAuthorizationAuditLogsRequest, PrincipalEffectivePermissionsResponse,
        PrincipalListQuery,
    },
    state::AppState,
    utils::{require_db, ApiResponse},
};

pub fn principal_admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/principals", get(list_principals_handler))
        .route(
            "/v1/admin/authorization-audit-logs",
            get(list_authorization_audit_logs_handler),
        )
        .route(
            "/v1/admin/refresh-sessions",
            get(list_refresh_sessions_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}",
            get(get_principal_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/roles",
            get(get_principal_roles_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/effective-permissions",
            get(get_principal_effective_permissions_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/refresh-sessions",
            get(list_principal_refresh_sessions_handler),
        )
}

/// Mounts principal role and session mutations for named human administrators.
pub fn human_admin_principal_mutation_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/authorization-audit-logs/cleanup",
            post(cleanup_authorization_audit_logs_handler),
        )
        .route(
            "/v1/admin/refresh-sessions/{session_id}",
            delete(revoke_refresh_session_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/roles",
            post(assign_principal_role_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/roles/{role_id}",
            delete(revoke_principal_role_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/refresh-sessions",
            delete(revoke_principal_refresh_sessions_handler),
        )
        .route(
            "/v1/admin/principals/{principal_id}/refresh-sessions/{session_id}",
            delete(revoke_principal_refresh_session_handler),
        )
}

#[derive(Debug, Deserialize)]
struct RefreshSessionListQuery {
    include_revoked: Option<bool>,
    organization_id: Option<String>,
    principal_id: Option<String>,
    client_id: Option<String>,
    login_ip: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// Resolve the signed Tenant context for session administration. A client
/// supplied organization filter can only repeat the signed claim; it cannot
/// create a new scope. Platform administrators use an explicit Global scope.
fn verified_session_scope(
    claims: &Claims,
    requested_organization_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), AuthError> {
    let is_platform_admin = claims.has_scope("admin") || claims.has_role("admin");
    if let Some(context_organization_id) = claims.organization_id.as_deref() {
        if requested_organization_id.is_some_and(|requested| requested != context_organization_id) {
            return Err(AuthError::Forbidden);
        }
        let principal_id = claims.principal_id.clone().ok_or(AuthError::InvalidToken)?;
        return Ok((
            Some(principal_id),
            Some(context_organization_id.to_string()),
        ));
    }
    if !is_platform_admin {
        return Err(AuthError::Forbidden);
    }
    // A platform administrator stays in Global database scope. The optional
    // organization value remains an explicit SQL filter and never becomes a
    // Tenant context derived from the client request.
    Ok((None, requested_organization_id.map(str::to_owned)))
}

async fn list_principals_handler(
    claims: Claims,
    State(state): State<AppState>,
    Query(query): Query<PrincipalListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let (principals, has_more) = crate::db::list_principals_page_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        query.principal_type.as_deref(),
        query.active,
        query.limit.unwrap_or(50).clamp(1, 200),
        query.offset.unwrap_or(0).max(0),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    Ok(Json(json!({
        "success": true,
        "data": principals,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

async fn list_authorization_audit_logs_handler(
    claims: Claims,
    State(state): State<AppState>,
    Query(query): Query<AuthorizationAuditLogListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let (scope_principal_id, scope_organization_id) =
        verified_session_scope(&claims, query.organization_id.as_deref())?;
    let (logs, has_more) = crate::db::list_authorization_audit_logs_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        query.principal_id.as_deref(),
        query.decision.as_deref(),
        query.permission_name.as_deref(),
        query.resource_id.as_deref(),
        limit,
        offset,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": logs,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

async fn cleanup_authorization_audit_logs_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CleanupAuthorizationAuditLogsRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let retention_days = payload
        .retention_days
        .unwrap_or(state.config.audit_log_retention_days)
        .clamp(1, 3650);
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let deleted = crate::db::cleanup_old_authorization_audit_logs_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        retention_days,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "retention_days": retention_days,
        "deleted": deleted,
    })))
}

async fn list_refresh_sessions_handler(
    claims: Claims,
    State(state): State<AppState>,
    Query(query): Query<RefreshSessionListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let (scope_principal_id, scope_organization_id) =
        verified_session_scope(&claims, query.organization_id.as_deref())?;
    let (sessions, has_more) = crate::db::list_refresh_sessions_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        query.include_revoked.unwrap_or(false),
        query.principal_id.as_deref(),
        query.client_id.as_deref(),
        query.login_ip.as_deref(),
        limit,
        offset,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": sessions,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

async fn revoke_refresh_session_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let revoked = crate::db::revoke_refresh_session_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &session_id,
        Some("admin_revoked"),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
    if !revoked {
        return Err(AuthError::NotFound);
    }
    crate::db::create_audit_log(
        db,
        "refresh_session.revoked",
        Some(&claims.sub),
        Some(&format!("session_id={}", session_id)),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": "Refresh session revoked successfully"
    })))
}

async fn get_principal_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(principal_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let principal = crate::db::get_principal_by_id_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &principal_id,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?
    .ok_or(AuthError::NotFound)?;

    Ok(Json(json!({
        "success": true,
        "data": principal
    })))
}

async fn get_principal_roles_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(principal_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let roles = crate::db::get_principal_roles_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &principal_id,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": roles
    })))
}

async fn assign_principal_role_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(principal_id): Path<String>,
    Json(payload): Json<AssignRoleRequest>,
) -> ApiResponse {
    crate::routes::mfa::require_recent_mfa_for_user_claims(&state, &claims).await?;
    let db = require_db(&state)?;
    let assignment = if let Some(organization_id) = claims.organization_id.as_deref() {
        let actor_principal_id = claims.principal_id.as_deref().ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"success": false, "error": "Missing principal context"})),
            )
        })?;
        crate::db::assign_organization_role_as_manager(
            db,
            organization_id,
            actor_principal_id,
            &principal_id,
            &payload.role_id,
        )
        .await
        .map(|_| ())
    } else {
        crate::db::assign_role_to_principal(db, &principal_id, &payload.role_id).await
    };
    assignment.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": e.to_string() })),
        )
    })?;
    crate::db::create_audit_log(
        db,
        "principal.role_assigned",
        Some(&claims.sub),
        Some(&format!(
            "principal_id={}, role_id={}",
            principal_id, payload.role_id
        )),
    )
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Failed to audit principal role assignment: {e}") })),
        )
    })?;

    Ok(Json(json!({
        "success": true,
        "message": "Role assigned to principal successfully"
    })))
}

async fn revoke_principal_role_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((principal_id, role_id)): Path<(String, String)>,
) -> ApiResponse {
    crate::routes::mfa::require_recent_mfa_for_user_claims(&state, &claims).await?;
    let db = require_db(&state)?;
    let revoked = if let Some(organization_id) = claims.organization_id.as_deref() {
        let actor_principal_id = claims.principal_id.as_deref().ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"success": false, "error": "Missing principal context"})),
            )
        })?;
        crate::db::revoke_organization_role_as_manager(
            db,
            organization_id,
            actor_principal_id,
            &principal_id,
            &role_id,
        )
        .await
        .map(|_| true)
    } else {
        crate::db::revoke_role_from_principal(db, &principal_id, &role_id).await
    }
    .map_err(|e| {
        if e.to_string() == crate::admin_guard::LAST_PLATFORM_ADMIN_REASON {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "success": false,
                    "error": crate::admin_guard::LAST_PLATFORM_ADMIN_REASON,
                    "message": "At least one active platform administrator must remain",
                })),
            );
        }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "success": false, "error": format!("Failed to revoke principal role: {e}") })),
            )
        })?;
    if !revoked {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "success": false, "error": "Principal role binding not found" })),
        ));
    }
    crate::db::create_audit_log(
        db,
        "principal.role_revoked",
        Some(&claims.sub),
        Some(&format!(
            "principal_id={}, role_id={}",
            principal_id, role_id
        )),
    )
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Failed to audit principal role revocation: {e}") })),
        )
    })?;

    Ok(Json(json!({
        "success": true,
        "message": "Role revoked from principal successfully"
    })))
}

async fn get_principal_effective_permissions_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(principal_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let principal = crate::db::get_principal_by_id_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &principal_id,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?
    .ok_or(AuthError::NotFound)?;
    let roles = crate::db::get_principal_roles_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &principal.id,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
    let permissions = crate::db::get_principal_permissions_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &principal.id,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": PrincipalEffectivePermissionsResponse {
            principal,
            roles,
            permissions,
        }
    })))
}

async fn list_principal_refresh_sessions_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(principal_id): Path<String>,
    Query(query): Query<RefreshSessionListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    if crate::db::get_principal_by_id(db, &principal_id)
        .await
        .map_err(|e| AuthError::DatabaseError(e.to_string()))?
        .is_none()
    {
        return Err(AuthError::NotFound);
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let (sessions, has_more) = crate::db::list_refresh_sessions_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        query.include_revoked.unwrap_or(false),
        Some(&principal_id),
        None,
        None,
        limit,
        offset,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": sessions,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

async fn revoke_principal_refresh_sessions_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(principal_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let revoked = crate::db::revoke_principal_refresh_sessions_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        &principal_id,
        scope_organization_id.as_deref(),
        Some("admin_revoked"),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
    crate::db::create_audit_log(
        db,
        "principal.refresh_sessions_revoked",
        Some(&claims.sub),
        Some(&format!(
            "principal_id={}, revoked={}",
            principal_id, revoked
        )),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "revoked": revoked
    })))
}

async fn revoke_principal_refresh_session_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path((principal_id, session_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let (scope_principal_id, scope_organization_id) = verified_session_scope(&claims, None)?;
    let sessions = crate::db::list_refresh_sessions_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        true,
        Some(&principal_id),
        None,
        None,
        i64::MAX,
        0,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?
    .0;
    if !sessions.iter().any(|session| session.id == session_id) {
        return Err(AuthError::NotFound);
    }
    let revoked = crate::db::revoke_refresh_session_in_verified_scope(
        db,
        scope_principal_id.as_deref(),
        scope_organization_id.as_deref(),
        &session_id,
        Some("admin_revoked"),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
    if !revoked {
        return Err(AuthError::NotFound);
    }
    crate::db::create_audit_log(
        db,
        "principal.refresh_session_revoked",
        Some(&claims.sub),
        Some(&format!(
            "principal_id={}, session_id={}",
            principal_id, session_id
        )),
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": "Refresh session revoked successfully"
    })))
}
