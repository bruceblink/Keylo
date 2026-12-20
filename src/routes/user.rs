use crate::utils::validate_password_complexity;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
    routing::{delete, get, post, put},
    Router,
};
use serde_json::json;
use std::collections::HashMap;

use crate::handlers::request_email_verification;
use crate::{
    db::*,
    errors::is_unique_violation,
    handlers::user::{
        get_third_party_import_job_status, import_third_party_users, start_third_party_import_job,
    },
    models::{Claims, *},
    state::AppState,
    utils::{require_db, ApiResponse},
};

enum SelfUserIdentity<'a> {
    Id(&'a str),
    Username(&'a str),
}

fn self_user_identity_from_claims(claims: &Claims) -> Result<SelfUserIdentity<'_>, &'static str> {
    if matches!(claims.principal_type.as_deref(), Some(kind) if kind != "user") {
        return Err("Missing uid in token");
    }

    if let Some(uid) = claims.uid.as_deref() {
        return Ok(SelfUserIdentity::Id(uid));
    }

    claims
        .sub
        .strip_prefix("user:")
        .map(SelfUserIdentity::Username)
        .ok_or("Missing uid in token")
}

fn validate_optional_password(password: Option<&str>) -> Result<(), &'static str> {
    if let Some(password) = password {
        validate_password_complexity(password)?;
    }

    Ok(())
}

fn invalid_password_response(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "success": false,
            "error": message,
        })),
    )
}

fn user_admin_write_error_response(
    error: &anyhow::Error,
    action: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    if error.to_string() == crate::k4_admin_guard::LAST_PLATFORM_ADMIN_REASON {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "success": false,
                "error": crate::k4_admin_guard::LAST_PLATFORM_ADMIN_REASON,
                "message": "At least one active platform administrator must remain",
            })),
        );
    }

    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "success": false,
            "error": format!("Failed to {action} user: {error}"),
        })),
    )
}

/// Resolve a signed administrator Tenant scope before reading or mutating a user.
/// Platform administrators use explicit Global scope; tenant administrators must
/// have active membership and the target user must belong to the same organization.
async fn resolve_admin_user_scope(
    state: &AppState,
    claims: &Claims,
    target_user_id: Option<&str>,
) -> Result<Option<String>, (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(state)?;
    if let Some(organization_id) = claims.organization_id.as_deref() {
        let actor_principal_id = claims.principal_id.as_deref().ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"success": false, "error": "Missing principal context"})),
            )
        })?;
        let actor_member = crate::db::user::principal_is_active_in_organization(
            db,
            actor_principal_id,
            organization_id,
        )
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "error": error.to_string()})),
            )
        })?;
        if !actor_member {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"success": false, "error": "Active organization membership required"})),
            ));
        }
        if let Some(user_id) = target_user_id {
            let target_member =
                crate::db::user::user_is_active_in_organization(db, user_id, organization_id)
                    .await
                    .map_err(|error| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"success": false, "error": error.to_string()})),
                        )
                    })?;
            if !target_member {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(
                        json!({"success": false, "error": "User is outside the active organization"}),
                    ),
                ));
            }
        }
        return Ok(Some(organization_id.to_string()));
    }
    if claims.has_scope("admin") || claims.has_role("admin") {
        return Ok(None);
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(json!({"success": false, "error": "Administrator context required"})),
    ))
}

pub(crate) fn require_global_user_admin(
    claims: &Claims,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if claims.organization_id.is_none() && (claims.has_scope("admin") || claims.has_role("admin")) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "error": "Platform administrator context required"})),
        ))
    }
}

pub fn user_routes() -> Router<AppState> {
    admin_user_routes().merge(self_user_routes())
}

pub fn admin_user_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/users", get(list_users_handler))
        .route("/v1/admin/users", post(create_user_handler))
        .route("/v1/admin/users/provision", post(provision_user_handler))
        .route("/v1/admin/users/{user_id}", get(get_user_handler))
        .route("/v1/admin/users/{user_id}", put(update_user_handler))
        .route("/v1/admin/users/{user_id}", delete(delete_user_handler))
        .route(
            "/v1/admin/users/{user_id}/effective-permissions",
            get(get_user_effective_permissions_handler),
        )
        .route(
            "/v1/admin/users/migrations/import",
            post(import_third_party_users),
        )
        .route(
            "/v1/admin/users/migrations/jobs",
            post(start_third_party_import_job),
        )
        .route(
            "/v1/admin/users/migrations/jobs/{job_id}",
            get(get_third_party_import_job_status),
        )
        .route(
            "/v1/admin/users/{user_id}/reset-password",
            post(reset_user_password_handler),
        )
        .route(
            "/v1/admin/users/{user_id}/verify-email",
            post(verify_user_email_handler),
        )
}

pub fn self_user_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/user/email-verification/request",
            post(request_email_verification),
        )
        .route("/v1/user/change-password", post(change_password_handler))
        .merge(crate::routes::mfa::mfa_routes())
}

async fn list_users_handler(
    claims: Claims,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResponse {
    let db = require_db(&state)?;
    let organization_id = resolve_admin_user_scope(&state, &claims, None).await?;
    let limit = params
        .get("limit")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let offset = params
        .get("offset")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);

    match list_users_page_in_verified_scope(
        db,
        claims.principal_id.as_deref(),
        organization_id.as_deref(),
        limit,
        offset,
    )
    .await
    {
        Ok((users, has_more)) => Ok(Json(json!({
            "success": true,
            "data": users,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "has_more": has_more,
                "next_offset": has_more.then_some(offset + limit),
            },
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to list users: {}", e),
            })),
        )),
    }
}

async fn create_user_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(req): Json<CreateUserRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;
    require_global_user_admin(&claims)?;

    if let Err(msg) = validate_optional_password(req.password.as_deref()) {
        return Err(invalid_password_response(msg));
    }

    match create_user(db, &req.username, &req.email, req.password.as_deref()).await {
        Ok(user) => Ok(Json(json!({
            "success": true,
            "data": user,
        }))),
        Err(e) => {
            if is_unique_violation(e.as_ref()) {
                Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "success": false,
                        "error": "Username or email already exists",
                    })),
                ))
            } else {
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "error": format!("Failed to create user: {}", e),
                    })),
                ))
            }
        }
    }
}

async fn provision_user_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(req): Json<ProvisionUserRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;
    require_global_user_admin(&claims)?;

    if let Err(msg) = validate_optional_password(req.password.as_deref()) {
        return Err(invalid_password_response(msg));
    }

    let user_class = req
        .user_class
        .as_deref()
        .unwrap_or(USER_CLASS_EXTERNAL_CUSTOMER);

    match provision_user_with_roles_as_class(
        db,
        &req.username,
        &req.email,
        req.password.as_deref(),
        user_class,
        &req.role_ids,
        &req.role_names,
    )
    .await
    {
        Ok((user, roles, permissions)) => {
            create_audit_log(
                db,
                "user.provisioned",
                Some(&claims.sub),
                Some(&format!(
                    "user_id={}, user_class={}, role_ids={}, role_names={}",
                    user.id,
                    user.user_class,
                    req.role_ids.join(","),
                    req.role_names.join(",")
                )),
            )
            .await
            .ok();

            Ok(Json(json!({
                "success": true,
                "data": ProvisionUserResponse {
                    user,
                    roles,
                    permissions,
                }
            })))
        }
        Err(e) => {
            let message = e.to_string();
            if is_unique_violation(e.as_ref()) {
                Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "success": false,
                        "error": "conflict",
                        "message": "Username or email already exists",
                    })),
                ))
            } else if message.contains("role_not_bound") {
                Err((
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "success": false,
                        "error": "role_not_bound",
                        "message": message,
                    })),
                ))
            } else if message == "invalid_user_class" {
                Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "success": false,
                        "error": "invalid_user_class",
                        "message": "user_class must be internal_employee or external_customer",
                    })),
                ))
            } else if message.starts_with("role_not_assignable_to_principal_type")
                || message.starts_with("invalid_role_assignable_to")
                || message.starts_with("external_customer_cannot_receive_platform_role")
                || message.starts_with("organization_role_requires_organization_binding")
            {
                Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "success": false,
                        "error": "invalid_role_assignment",
                        "message": message,
                    })),
                ))
            } else {
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "error": "internal_server_error",
                        "message": format!("Failed to provision user: {}", message),
                    })),
                ))
            }
        }
    }
}

async fn get_user_effective_permissions_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(user_id): Path<String>,
) -> ApiResponse {
    let db = require_db(&state)?;
    resolve_admin_user_scope(&state, &claims, Some(&user_id)).await?;

    match get_effective_permissions(db, &user_id).await {
        Ok((roles, permissions)) => Ok(Json(json!({
            "success": true,
            "data": EffectivePermissionsResponse {
                user_id,
                roles,
                permissions,
            }
        }))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to get effective permissions: {}", e),
            })),
        )),
    }
}

async fn get_user_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(user_id): Path<String>,
) -> ApiResponse {
    let db = require_db(&state)?;
    resolve_admin_user_scope(&state, &claims, Some(&user_id)).await?;

    match crate::db::user::get_user_by_id(db, &user_id).await {
        Ok(Some(user)) => Ok(Json(json!({
            "success": true,
            "data": user,
        }))),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "User not found",
            })),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to fetch user: {}", e),
            })),
        )),
    }
}

async fn update_user_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;

    resolve_admin_user_scope(&state, &claims, Some(&user_id)).await?;

    if req.password.is_some() || req.active == Some(false) {
        crate::routes::mfa::require_recent_mfa_for_user_claims(&state, &claims).await?;
    }

    if let Err(msg) = validate_optional_password(req.password.as_deref()) {
        return Err(invalid_password_response(msg));
    }

    match crate::db::user::update_user(
        db,
        &user_id,
        req.username.as_deref(),
        req.email.as_deref(),
        req.password.as_deref(),
        req.active,
        Some(&claims.sub),
    )
    .await
    {
        Ok(Some(user)) => Ok(Json(json!({
            "success": true,
            "data": user,
        }))),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "User not found",
            })),
        )),
        Err(e) => Err(user_admin_write_error_response(&e, "update")),
    }
}

async fn delete_user_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(user_id): Path<String>,
) -> ApiResponse {
    let db = require_db(&state)?;

    resolve_admin_user_scope(&state, &claims, Some(&user_id)).await?;

    crate::routes::mfa::require_recent_mfa_for_user_claims(&state, &claims).await?;

    match crate::db::user::delete_user(db, &user_id, Some(&claims.sub)).await {
        Ok(true) => Ok(Json(json!({
            "success": true,
            "message": "User deleted successfully",
        }))),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "User not found",
            })),
        )),
        Err(e) => Err(user_admin_write_error_response(&e, "delete")),
    }
}

async fn reset_user_password_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    Json(req): Json<ResetPasswordRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;

    resolve_admin_user_scope(&state, &claims, Some(&user_id)).await?;

    crate::routes::mfa::require_recent_mfa_for_user_claims(&state, &claims).await?;

    if let Err(msg) = validate_optional_password(Some(&req.password)) {
        return Err(invalid_password_response(msg));
    }

    match crate::db::user::reset_user_password(db, &user_id, &req.password, Some(&claims.sub)).await
    {
        Ok(true) => Ok(Json(json!({
            "success": true,
            "message": "Password reset successfully",
        }))),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "User not found",
            })),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to reset password: {}", e),
            })),
        )),
    }
}

/// Mark a user's current email as verified after an administrator completes recent MFA.
async fn verify_user_email_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(user_id): Path<String>,
) -> ApiResponse {
    let db = require_db(&state)?;

    resolve_admin_user_scope(&state, &claims, Some(&user_id)).await?;

    crate::routes::mfa::require_recent_mfa_for_user_claims(&state, &claims).await?;

    let user = crate::db::user::get_user_by_id(db, &user_id)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to fetch user: {}", error),
                })),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "success": false,
                    "error": "User not found",
                })),
            )
        })?;

    crate::db::user::mark_user_email_verified(db, &user.id, Some(&claims.sub))
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to verify user email: {}", error),
                })),
            )
        })?;

    Ok(Json(json!({
        "success": true,
        "data": {
            "user_id": user.id,
            "email_verified": true,
        },
    })))
}

async fn change_password_handler(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;

    let user_id = match self_user_identity_from_claims(&claims) {
        Ok(SelfUserIdentity::Id(uid)) => uid.to_string(),
        Ok(SelfUserIdentity::Username(username)) => {
            tracing::debug!("Looking up user by username: {}", username);
            match crate::db::user::get_user_by_username(db, username).await {
                Ok(Some(user)) => {
                    tracing::debug!("Found user: {}", user.id);
                    user.id
                }
                Ok(None) => {
                    tracing::warn!("User not found for username: {}", username);
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "success": false,
                            "error": "User not found",
                        })),
                    ));
                }
                Err(e) => {
                    tracing::warn!("Database error: {}", e);
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({
                            "success": false,
                            "error": format!("Failed to find user: {}", e),
                        })),
                    ));
                }
            }
        }
        Err(message) => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "success": false,
                    "error": message,
                })),
            ));
        }
    };

    crate::routes::mfa::require_recent_mfa_for_enabled_user(&state, &user_id, &claims.jti).await?;

    // 验证新密码复杂度
    if let Err(msg) = validate_password_complexity(&req.new_password) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "success": false,
                "error": msg,
            })),
        ));
    }

    match crate::db::user::change_user_password(
        db,
        &user_id,
        &req.current_password,
        &req.new_password,
        Some(&claims.sub),
    )
    .await
    {
        Ok(true) => Ok(Json(json!({
            "success": true,
            "message": "Password changed successfully",
        }))),
        Ok(false) => Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "success": false,
                "error": "Current password is incorrect or user not found",
            })),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to change password: {}", e),
            })),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(sub: &str, uid: Option<&str>, principal_type: Option<&str>) -> Claims {
        Claims {
            sub: sub.to_string(),
            uid: uid.map(str::to_string),
            principal_id: Some("principal-1".to_string()),
            principal_type: principal_type.map(str::to_string),
            organization_id: None,
            tenant_id: None,
            customer_support_grant_id: None,
            password_change_required: false,
            iss: "keylo".to_string(),
            aud: "admin-backend".to_string(),
            scope: vec!["read".to_string(), "write".to_string()],
            role: vec!["user".to_string()],
            token_type: "access".to_string(),
            exp: 1,
            iat: 1,
            jti: "jti-1".to_string(),
        }
    }

    #[test]
    fn self_user_identity_uses_uid() {
        let claims = claims("user:alice", Some("user-id"), Some("user"));

        match self_user_identity_from_claims(&claims).unwrap() {
            SelfUserIdentity::Id(value) => assert_eq!(value, "user-id"),
            SelfUserIdentity::Username(_) => panic!("expected uid identity"),
        }
    }

    #[test]
    fn self_user_identity_allows_legacy_user_subject() {
        let claims = claims("user:alice", None, None);

        match self_user_identity_from_claims(&claims).unwrap() {
            SelfUserIdentity::Username(value) => assert_eq!(value, "alice"),
            SelfUserIdentity::Id(_) => panic!("expected username identity"),
        }
    }

    #[test]
    fn self_user_identity_rejects_client_principal() {
        let claims = claims("client:web", Some("user-id"), Some("client"));

        assert!(self_user_identity_from_claims(&claims).is_err());
    }

    #[test]
    fn validate_optional_password_allows_absent_password() {
        assert!(validate_optional_password(None).is_ok());
    }

    #[test]
    fn validate_optional_password_rejects_weak_password() {
        assert_eq!(
            validate_optional_password(Some("short")).unwrap_err(),
            "Password must be at least 8 characters long"
        );
    }

    #[test]
    fn validate_optional_password_accepts_complex_password() {
        assert!(validate_optional_password(Some("Password123!")).is_ok());
    }
}
