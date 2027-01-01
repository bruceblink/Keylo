use crate::api_registry::AccessType;
use crate::errors::AuthError;
use crate::models::service::ServiceClaims;
use crate::models::{Claims, USER_CLASS_INTERNAL_EMPLOYEE};
use crate::operation_pdp::{self, OperationRequest};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::headers::authorization::Bearer;
use axum_extra::headers::Authorization;
use axum_extra::TypedHeader;
use serde_json::json;

fn bearer_token(auth: Option<TypedHeader<Authorization<Bearer>>>) -> Result<String, AuthError> {
    auth.map(|TypedHeader(Authorization(bearer))| bearer.token().to_string())
        .ok_or(AuthError::Unauthorized)
}

/// Keep a temporary password token inside the recovery flow until the user
/// replaces the reset password; MFA verification remains available for accounts
/// whose normal password change policy requires a recent factor.
fn password_change_allowed_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth/me" | "/v1/auth/logout" | "/v1/user/change-password" | "/v1/user/mfa/verify"
    )
}

/// Reject recovery-only access tokens before they can exercise normal authority.
pub(crate) fn ensure_password_change_complete(claims: &Claims) -> Result<(), AuthError> {
    if claims.password_change_required {
        return Err(AuthError::PasswordChangeRequired);
    }
    Ok(())
}

fn service_id_from_subject(subject: &str) -> Option<&str> {
    subject.strip_prefix("service:")
}

fn enforce_registered_operation_boundary(
    request: &Request<Body>,
    access_type: Option<AccessType>,
    application_scope: Option<&str>,
    organization_id: Option<&str>,
) -> Option<Response> {
    let Some(method) = operation_pdp::http_method(request.method()) else {
        return Some(
            (
                StatusCode::FORBIDDEN,
                axum::Json(json!({"success": false, "error": "operation_method_mismatch"})),
            )
                .into_response(),
        );
    };
    let result = operation_pdp::evaluate_registered_boundary(OperationRequest {
        method,
        path: request.uri().path(),
        access_type,
        application_scope,
        organization_id,
        permissions: &[],
    });
    match result {
        Ok(_) => None,
        Err(error) => Some(
            (
                StatusCode::FORBIDDEN,
                axum::Json(json!({"success": false, "error": error.to_string()})),
            )
                .into_response(),
        ),
    }
}

/// Select the registry boundary context from the route's declared access type.
///
/// The authentication layer runs before the route-family middleware. Admin
/// routes therefore need the Admin/PlatformAdmin boundary here so an admin
/// access token can reach the live administrator check. User and legacy
/// authenticated routes retain the client application scope.
fn authenticated_boundary_context(
    method: &Method,
    path: &str,
) -> (Option<AccessType>, Option<&'static str>) {
    match operation_pdp::access_type_for_request(method, path) {
        Ok(AccessType::Admin) => (Some(AccessType::Admin), Some("admin")),
        Ok(AccessType::PlatformAdmin) => (Some(AccessType::PlatformAdmin), Some("admin")),
        Ok(AccessType::User) => (Some(AccessType::User), Some("client")),
        Ok(_) | Err(_) => (Some(AccessType::Authenticated), Some("client")),
    }
}

pub async fn public_operation_pdp_middleware(
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(response) =
        enforce_registered_operation_boundary(&request, None, Some("client"), None)
    {
        return Ok(response);
    }
    Ok(next.run(request).await)
}

pub async fn setup_operation_pdp_middleware(
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(response) = enforce_registered_operation_boundary(
        &request,
        Some(AccessType::Setup),
        Some("setup"),
        None,
    ) {
        return Ok(response);
    }
    Ok(next.run(request).await)
}

fn ensure_access_claims(
    claims: &Claims,
    required_role: Option<&str>,
    required_scope: Option<&str>,
    required_audience: Option<&str>,
) -> Result<(), AuthError> {
    if claims.token_type != "access" {
        return Err(AuthError::TokenTypeInvalid);
    }

    if let Some(role) = required_role {
        if !claims.has_role(role) {
            return Err(AuthError::InsufficientRole);
        }
    }

    if let Some(scope) = required_scope {
        if !claims.has_scope(scope) {
            return Err(AuthError::InsufficientScope);
        }
    }

    if let Some(audience) = required_audience {
        if !claims.has_audience(audience) {
            return Err(AuthError::InvalidAudience);
        }
    }

    Ok(())
}

/// Validates the fixed claim shape used only by customer-support read routes.
///
/// A support token never inherits ordinary `access` authority. Its grant id and
/// target organization are mandatory because route handlers re-check both
/// values against the database before exposing any customer data.
fn ensure_customer_support_access_claims(claims: &Claims) -> Result<(), AuthError> {
    if claims.token_type != "customer_support_access" {
        return Err(AuthError::TokenTypeInvalid);
    }
    if claims.principal_type.as_deref() != Some("user")
        || claims.uid.as_deref().is_none_or(str::is_empty)
        || claims.principal_id.as_deref().is_none_or(str::is_empty)
        || claims.organization_id.as_deref().is_none_or(str::is_empty)
        || claims
            .customer_support_grant_id
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Err(AuthError::InvalidToken);
    }
    if !claims.has_role("customer_support") {
        return Err(AuthError::InsufficientRole);
    }
    if !claims.has_audience(crate::models::KEYLO_API_AUDIENCE) {
        return Err(AuthError::InvalidAudience);
    }

    Ok(())
}

fn ensure_service_claims(
    claims: &ServiceClaims,
    required_scope: Option<&str>,
    required_audience: Option<&str>,
) -> Result<(), AuthError> {
    if claims.token_type != "service_access" {
        return Err(AuthError::TokenTypeInvalid);
    }

    if claims.role.as_deref() != Some("service") {
        return Err(AuthError::InsufficientRole);
    }

    if let Some(scope) = required_scope {
        if !claims.scope.iter().any(|value| value == scope) {
            return Err(AuthError::InsufficientScope);
        }
    }

    if let Some(audience) = required_audience {
        if claims.aud != audience && claims.aud != "*" {
            return Err(AuthError::InvalidAudience);
        }
    }

    Ok(())
}

/// Revalidates a service JWT against the stored client and tenant boundary.
///
/// Service tokens carry a signed organization id, but organization status and
/// machine membership can change after issuance. Every protected service route
/// therefore checks the immutable client scope and current lifecycle state.
async fn ensure_service_claims_live(
    state: &AppState,
    claims: &ServiceClaims,
) -> Result<(), AuthError> {
    let service_id = service_id_from_subject(&claims.sub).ok_or(AuthError::InvalidToken)?;
    if claims.principal_id.is_none() || claims.principal_type.as_deref() != Some("service") {
        return Err(AuthError::InvalidToken);
    }

    let db = state.db.as_deref().ok_or_else(|| {
        AuthError::DatabaseError("Database required for service authentication".to_string())
    })?;
    let active = crate::db::service::service_token_context_is_active(
        db,
        service_id,
        claims.principal_id.as_deref(),
        claims.organization_id.as_deref(),
    )
    .await
    .map_err(|_| AuthError::DatabaseError("Service authorization failed".to_string()))?;

    active.then_some(()).ok_or(AuthError::Forbidden)
}

/// Reject disabled Principals on every protected request so user disable takes effect immediately.
async fn ensure_claim_principal_active(
    db: &sqlx::PgPool,
    claims: &Claims,
) -> Result<(), AuthError> {
    if let Some(principal_id) = claims.principal_id.as_deref() {
        return crate::db::get_principal_by_id(db, principal_id)
            .await
            .map_err(|_| AuthError::DatabaseError("Failed to resolve token principal".to_string()))?
            .filter(|principal| principal.active)
            .map(|_| ())
            .ok_or(AuthError::InvalidToken);
    }
    if claims.principal_type.as_deref() == Some("user") {
        if let Some(user_id) = claims.uid.as_deref() {
            return crate::db::get_user_by_id(db, user_id)
                .await
                .map_err(|_| AuthError::DatabaseError("Failed to resolve token user".to_string()))?
                .filter(|user| user.active)
                .map(|_| ())
                .ok_or(AuthError::InvalidToken);
        }
    }
    Ok(())
}

/// 认证中间件 - 检查token是否在黑名单中
pub async fn auth_middleware(
    State(state): State<AppState>,
    auth: Option<TypedHeader<Authorization<Bearer>>>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let token = match bearer_token(auth) {
        Ok(token) => token,
        Err(err) => return Ok(err.into_response()),
    };

    // 先验证 JWT 是否有效（签名、过期、aud 等）
    let claims = match state.jwt_keys.decode_token(&token) {
        Ok(claims) => claims,
        Err(err) => return Ok(err.into_response()),
    };

    // 仅允许 access token 访问受保护接口
    if claims.token_type != "access" {
        return Ok(AuthError::TokenTypeInvalid.into_response());
    }

    // 检查token是否在黑名单中
    if let Some(db) = &state.db {
        match crate::db::is_token_blacklisted(db, &token).await {
            Ok(true) => {
                // Token在黑名单中，返回401
                let error_response = AuthError::InvalidToken;
                return Ok(error_response.into_response());
            }
            Ok(false) => {
                // Token不在黑名单中，继续处理
            }
            Err(_) => {
                // 数据库错误，返回500
                let error_response =
                    AuthError::DatabaseError("Database error during token validation".to_string());
                return Ok(error_response.into_response());
            }
        }
        if let Err(error) = ensure_claim_principal_active(db, &claims).await {
            return Ok(error.into_response());
        }
    }

    if !password_change_allowed_path(request.uri().path()) {
        if let Err(error) = ensure_password_change_complete(&claims) {
            return Ok(error.into_response());
        }
    }

    let (boundary_access_type, boundary_application_scope) =
        authenticated_boundary_context(request.method(), request.uri().path());
    if let Some(response) = enforce_registered_operation_boundary(
        &request,
        boundary_access_type,
        boundary_application_scope,
        claims.organization_id.as_deref().or(Some("global")),
    ) {
        return Ok(response);
    }

    // 将 claims 放入扩展，后续中间件或处理器可复用
    request.extensions_mut().insert(claims);

    // 继续处理请求
    Ok(next.run(request).await)
}

/// Authenticates a dedicated support token without widening normal access-token routes.
///
/// This middleware is mounted only around `/v1/customer-support/organizations/*`.
/// It verifies the signed token and current Principal state; each handler still
/// performs the grant, organization, and operation-specific database check.
pub async fn customer_support_auth_middleware(
    State(state): State<AppState>,
    auth: Option<TypedHeader<Authorization<Bearer>>>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let token = match bearer_token(auth) {
        Ok(token) => token,
        Err(err) => return Ok(err.into_response()),
    };
    let claims = match state.jwt_keys.decode_token(&token) {
        Ok(claims) => claims,
        Err(err) => return Ok(err.into_response()),
    };
    if let Err(err) = ensure_customer_support_access_claims(&claims) {
        return Ok(err.into_response());
    }

    let db = match state.db.as_deref() {
        Some(db) => db,
        None => {
            return Ok(AuthError::DatabaseError(
                "Database required for customer-support authentication".to_string(),
            )
            .into_response())
        }
    };
    match crate::db::is_token_blacklisted(db, &token).await {
        Ok(true) => return Ok(AuthError::InvalidToken.into_response()),
        Ok(false) => {}
        Err(_) => {
            return Ok(
                AuthError::DatabaseError("Token validation failed".to_string()).into_response(),
            )
        }
    }
    if let Err(err) = ensure_claim_principal_active(db, &claims).await {
        return Ok(err.into_response());
    }

    if let Some(response) = enforce_registered_operation_boundary(
        &request,
        Some(AccessType::CustomerSupport),
        Some("support"),
        claims.organization_id.as_deref().or(Some("global")),
    ) {
        return Ok(response);
    }

    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

/// 管理端鉴权：仅允许 admin 角色访问管理接口
pub async fn admin_authorization_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = match request.extensions().get::<Claims>() {
        Some(claims) => claims,
        None => return Ok(AuthError::Unauthorized.into_response()),
    };

    if let Err(err) = ensure_access_claims(
        claims,
        Some("admin"),
        Some("admin"),
        Some(crate::models::KEYLO_API_AUDIENCE),
    ) {
        return Ok(err.into_response());
    }

    // Recheck live authority rather than trusting a still-signed admin claim.
    // This closes access immediately when a human is reclassified or a client
    // loses its admin flag.
    let db = match state.db.as_deref() {
        Some(db) => db,
        None => {
            return Ok(AuthError::DatabaseError(
                "Database unavailable for platform access check".to_string(),
            )
            .into_response())
        }
    };
    let live_admin = match claims.principal_type.as_deref() {
        Some("user") => {
            let Some(user_id) = claims.uid.as_deref() else {
                return Ok(AuthError::InvalidToken.into_response());
            };
            match crate::db::user_is_platform_admin(db, user_id).await {
                Ok(allowed) => allowed,
                Err(_) => {
                    return Ok(AuthError::DatabaseError(
                        "Database error during platform access check".to_string(),
                    )
                    .into_response())
                }
            }
        }
        Some("client") => {
            let Some(client_id) = claims.sub.strip_prefix("client:") else {
                return Ok(AuthError::InvalidToken.into_response());
            };
            match crate::db::get_client_auth_info(db, client_id).await {
                Ok(Some((_, is_admin))) => is_admin,
                Ok(None) => false,
                Err(_) => {
                    return Ok(AuthError::DatabaseError(
                        "Database error during platform access check".to_string(),
                    )
                    .into_response())
                }
            }
        }
        _ => return Ok(AuthError::InsufficientRole.into_response()),
    };
    if !live_admin {
        return Ok(AuthError::InsufficientRole.into_response());
    }

    // The admin role establishes the route family boundary. Registered write
    // routes add an operation permission check. `admin.full` remains the
    // explicit break-glass permission for existing administrators.
    if claims.principal_type.as_deref() == Some("user") {
        let Some(user_id) = claims.uid.as_deref() else {
            return Ok(AuthError::InvalidToken.into_response());
        };
        let is_abac_policy_route = request.uri().path().starts_with("/v1/admin/abac/policies/");
        let required_permission = crate::middleware::rbac::admin_permission_for_request(
            request.method(),
            request.uri().path(),
        )
        .unwrap_or("admin.full");
        let registered_access_type = if is_abac_policy_route {
            Some(crate::api_registry::AccessType::Admin)
        } else {
            match crate::operation_pdp::access_type_for_request(
                request.method(),
                request.uri().path(),
            ) {
                Ok(access_type) => Some(access_type),
                Err(_) => {
                    return Ok((
                        StatusCode::FORBIDDEN,
                        axum::Json(json!({
                            "success": false,
                            "error": "operation_not_registered",
                        })),
                    )
                        .into_response())
                }
            }
        };
        if !is_abac_policy_route
            && matches!(
                registered_access_type,
                Some(
                    crate::api_registry::AccessType::Admin
                        | crate::api_registry::AccessType::PlatformAdmin
                )
            )
        {
            let method = crate::operation_pdp::http_method(request.method())
                .expect("registry access lookup already validated the method");
            let operation_permissions = [required_permission, "admin.full"];
            if let Err(error) =
                crate::operation_pdp::evaluate(crate::operation_pdp::OperationRequest {
                    method,
                    path: request.uri().path(),
                    access_type: registered_access_type,
                    application_scope: Some("admin"),
                    organization_id: claims.organization_id.as_deref().or(Some("global")),
                    permissions: &operation_permissions,
                })
            {
                return Ok((
                    StatusCode::FORBIDDEN,
                    axum::Json(json!({
                        "success": false,
                        "error": error.to_string(),
                    })),
                )
                    .into_response());
            }
        }
        let allowed = match crate::db::user_has_permission(db, user_id, required_permission).await {
            Ok(true) => true,
            Ok(false) if required_permission != "admin.full" => {
                match crate::db::user_has_permission(db, user_id, "admin.full").await {
                    Ok(has_full_permission) => has_full_permission,
                    Err(_) => {
                        return Ok(AuthError::DatabaseError(
                            "Database error during admin permission check".to_string(),
                        )
                        .into_response())
                    }
                }
            }
            Ok(false) => false,
            Err(_) => {
                return Ok(AuthError::DatabaseError(
                    "Database error during admin permission check".to_string(),
                )
                .into_response())
            }
        };
        if !allowed {
            if is_abac_policy_route {
                let detail = format!(
                    "permission={required_permission};path={}",
                    request.uri().path()
                );
                if let Err(error) = crate::db::create_audit_log(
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
            return Ok((
                StatusCode::FORBIDDEN,
                axum::Json(json!({
                    "success": false,
                    "error": "admin_permission_required",
                    "message": format!("The {required_permission} permission is required"),
                })),
            )
                .into_response());
        }
    }

    if request.method() != Method::GET && claims.principal_type.as_deref() == Some("user") {
        if let Some(user_id) = claims.uid.as_deref() {
            let mfa_enabled = match crate::db::get_totp_credential(db, user_id).await {
                Ok(credential) => {
                    credential.is_some_and(|credential| credential.enabled_at.is_some())
                }
                Err(_) => {
                    return Ok(AuthError::DatabaseError(
                        "Database error during MFA check".to_string(),
                    )
                    .into_response())
                }
            };
            if state.config.mfa_require_for_admins && !mfa_enabled {
                return Ok((
                    StatusCode::FORBIDDEN,
                    axum::Json(json!({
                        "success": false,
                        "error": "MFA enrollment is required for administrators",
                        "mfa_enrollment_required": true,
                    })),
                )
                    .into_response());
            }
            if mfa_enabled {
                match crate::db::has_recent_mfa_verification(db, user_id, &claims.jti).await {
                    Ok(true) => {}
                    Ok(false) => {
                        return Ok((
                            StatusCode::FORBIDDEN,
                            axum::Json(json!({
                                "success": false,
                                "error": "Recent MFA verification is required",
                                "mfa_required": true,
                            })),
                        )
                            .into_response())
                    }
                    Err(_) => {
                        return Ok(AuthError::DatabaseError(
                            "Database error during MFA verification check".to_string(),
                        )
                        .into_response())
                    }
                }
            }
        }
    }

    Ok(next.run(request).await)
}

/// Restrict a high-risk management operation to a named human administrator.
///
/// The regular admin middleware intentionally permits registered machine
/// administrators for automation. This boundary is applied only to routes that
/// change credentials or other human-controlled security state. It rechecks
/// the live employee/platform-admin record and requires a token-bound recent
/// TOTP or Passkey proof whenever the account has an enrolled factor.
pub async fn human_platform_admin_authorization_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = match request.extensions().get::<Claims>() {
        Some(claims) => claims,
        None => return Ok(AuthError::Unauthorized.into_response()),
    };
    if claims.principal_type.as_deref() != Some("user") {
        return Ok(AuthError::InsufficientRole.into_response());
    }
    let user_id = match claims.uid.as_deref().filter(|value| !value.is_empty()) {
        Some(user_id) => user_id,
        None => return Ok(AuthError::InvalidToken.into_response()),
    };
    let db = match state.db.as_deref() {
        Some(db) => db,
        None => {
            return Ok(AuthError::DatabaseError(
                "Database unavailable for human administrator check".to_string(),
            )
            .into_response())
        }
    };
    let user = match crate::db::get_user_by_id(db, user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => return Ok(AuthError::InvalidToken.into_response()),
        Err(_) => {
            return Ok(AuthError::DatabaseError(
                "Database error during human administrator check".to_string(),
            )
            .into_response())
        }
    };
    if !user.active || user.user_class != USER_CLASS_INTERNAL_EMPLOYEE {
        return Ok(AuthError::InsufficientRole.into_response());
    }
    match crate::db::user_is_platform_admin(db, user_id).await {
        Ok(true) => {}
        Ok(false) => return Ok(AuthError::InsufficientRole.into_response()),
        Err(_) => {
            return Ok(AuthError::DatabaseError(
                "Database error during human administrator check".to_string(),
            )
            .into_response())
        }
    }

    let totp_enabled = match crate::db::get_totp_credential(db, user_id).await {
        Ok(credential) => credential.is_some_and(|credential| credential.enabled_at.is_some()),
        Err(_) => {
            return Ok(AuthError::DatabaseError(
                "Database error during human administrator MFA check".to_string(),
            )
            .into_response())
        }
    };
    let passkey_enabled = match crate::db::has_enabled_passkey(db, user_id).await {
        Ok(enabled) => enabled,
        Err(_) => {
            return Ok(AuthError::DatabaseError(
                "Database error during human administrator Passkey check".to_string(),
            )
            .into_response())
        }
    };
    if state.config.mfa_require_for_admins && !totp_enabled && !passkey_enabled {
        return Ok(unauthorized_human_factor_response(
            "MFA enrollment is required for human administrators",
            "mfa_enrollment_required",
        ));
    }
    let recent_factor = if totp_enabled || passkey_enabled {
        match crate::db::has_recent_mfa_verification(db, user_id, &claims.jti).await {
            Ok(recent) => recent,
            Err(_) => {
                return Ok(AuthError::DatabaseError(
                    "Database error during human administrator MFA verification check".to_string(),
                )
                .into_response())
            }
        }
    } else {
        true
    };
    if !recent_factor {
        return Ok(unauthorized_human_factor_response(
            "Recent MFA or Passkey verification is required",
            "mfa_required",
        ));
    }

    Ok(next.run(request).await)
}

fn unauthorized_human_factor_response(message: &str, error: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(json!({
            "success": false,
            "error": error,
            "message": message,
        })),
    )
        .into_response()
}

/// Restricts platform-wide organization management to platform operators.
///
/// Human account class is loaded from the database on every request so moving
/// an account out of the internal workforce takes effect before its JWT expires.
pub async fn platform_admin_authorization_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = match request.extensions().get::<Claims>() {
        Some(claims) => claims.clone(),
        None => return Ok(AuthError::Unauthorized.into_response()),
    };
    let db = match state.db.as_deref() {
        Some(db) => db,
        None => {
            return Ok(AuthError::DatabaseError(
                "Database unavailable for platform access check".to_string(),
            )
            .into_response())
        }
    };

    let access_allowed = match claims.principal_type.as_deref() {
        Some("user") => {
            let Some(user_id) = claims.uid.as_deref() else {
                return Ok(AuthError::InvalidToken.into_response());
            };
            match crate::db::get_user_by_id(db, user_id).await {
                Ok(Some(user)) if user.active => user.user_class == USER_CLASS_INTERNAL_EMPLOYEE,
                Ok(Some(_)) => return Ok(AuthError::InvalidToken.into_response()),
                Ok(None) => return Ok(AuthError::InvalidToken.into_response()),
                Err(_) => {
                    return Ok(AuthError::DatabaseError(
                        "Database error during platform access check".to_string(),
                    )
                    .into_response())
                }
            }
        }
        Some("client") => {
            let Some(client_id) = claims.sub.strip_prefix("client:") else {
                return Ok(AuthError::InvalidToken.into_response());
            };
            match crate::db::get_client_auth_info(db, client_id).await {
                Ok(Some((_, is_admin_client))) => is_admin_client,
                Ok(None) => return Ok(AuthError::InvalidToken.into_response()),
                Err(_) => {
                    return Ok(AuthError::DatabaseError(
                        "Database error during platform access check".to_string(),
                    )
                    .into_response())
                }
            }
        }
        _ => return Ok(AuthError::InsufficientRole.into_response()),
    };

    if !access_allowed {
        return Ok(AuthError::Forbidden.into_response());
    }

    Ok(next.run(request).await)
}

/// User self-service routes require `user`, except the three exact MFA proof
/// POST routes may use `admin` for a user principal with a non-empty `uid`.
/// Those handlers bind every change to the token's own `uid`.
pub async fn user_authorization_middleware(
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = match request.extensions().get::<Claims>() {
        Some(claims) => claims,
        None => return Ok(AuthError::Unauthorized.into_response()),
    };

    let administrator_mfa_self_service = request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/v1/user/mfa/totp/enroll" | "/v1/user/mfa/totp/verify" | "/v1/user/mfa/verify"
        )
        && claims.principal_type.as_deref() == Some("user")
        && claims
            .uid
            .as_deref()
            .is_some_and(|user_id| !user_id.trim().is_empty())
        && claims.has_role("admin");
    let required_role = if administrator_mfa_self_service {
        "admin"
    } else {
        "user"
    };
    if let Err(err) = ensure_access_claims(
        claims,
        Some(required_role),
        Some("write"),
        Some(crate::models::KEYLO_API_AUDIENCE),
    ) {
        return Ok(err.into_response());
    }

    if let Some(response) = enforce_registered_operation_boundary(
        &request,
        Some(AccessType::User),
        Some("client"),
        claims.organization_id.as_deref().or(Some("global")),
    ) {
        return Ok(response);
    }

    Ok(next.run(request).await)
}

/// 服务间鉴权中间件
/// 验证 Bearer Token 为有效的 service_access JWT，并将 ServiceClaims 注入请求扩展
/// aud 字段的精确校验由后续授权中间件（ensure_service_claims）负责
pub async fn service_auth_middleware(
    State(state): State<AppState>,
    auth: Option<TypedHeader<Authorization<Bearer>>>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let token = match bearer_token(auth) {
        Ok(token) => token,
        Err(err) => return Ok(err.into_response()),
    };

    let claims = match crate::handlers::service::decode_service_token(&state, &token) {
        Ok(c) => c,
        Err(err) => return Ok(err.into_response()),
    };

    // 检查 Token 黑名单
    if let Some(db) = &state.db {
        match crate::db::is_token_blacklisted(db, &token).await {
            Ok(true) => return Ok(AuthError::InvalidToken.into_response()),
            Err(_) => {
                return Ok(
                    AuthError::DatabaseError("Token validation failed".to_string()).into_response(),
                )
            }
            Ok(false) => {}
        }
    }

    if let Err(err) = ensure_service_claims_live(&state, &claims).await {
        return Ok(err.into_response());
    }

    if let Some(response) = enforce_registered_operation_boundary(
        &request,
        Some(AccessType::Service),
        Some("service"),
        claims.organization_id.as_deref().or(Some("global")),
    ) {
        return Ok(response);
    }

    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

/// 面向授权中心集成的服务鉴权：
/// 在 JWT 层严格校验 audience = "keylo"（防御纵深），
/// 同时注入 ServiceClaims 供后续 service_integration_authorization_middleware 使用
pub async fn service_integration_auth_middleware(
    State(state): State<AppState>,
    auth: Option<TypedHeader<Authorization<Bearer>>>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let token = match bearer_token(auth) {
        Ok(token) => token,
        Err(err) => return Ok(err.into_response()),
    };

    let claims = match crate::handlers::service::decode_service_token_for_audience(
        &state,
        &token,
        crate::models::KEYLO_API_AUDIENCE,
    ) {
        Ok(c) => c,
        Err(err) => return Ok(err.into_response()),
    };

    // 检查 Token 黑名单
    if let Some(db) = &state.db {
        match crate::db::is_token_blacklisted(db, &token).await {
            Ok(true) => return Ok(AuthError::InvalidToken.into_response()),
            Err(_) => {
                return Ok(
                    AuthError::DatabaseError("Token validation failed".to_string()).into_response(),
                )
            }
            Ok(false) => {}
        }
    }

    if let Err(err) = ensure_service_claims_live(&state, &claims).await {
        return Ok(err.into_response());
    }

    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

/// 面向授权中心集成的服务鉴权：需要 service 角色、read scope、keylo audience
pub async fn service_integration_authorization_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = match request.extensions().get::<ServiceClaims>() {
        Some(claims) => claims,
        None => return Ok(AuthError::Unauthorized.into_response()),
    };

    if let Err(err) = ensure_service_claims(
        claims,
        Some("read"),
        Some(crate::models::KEYLO_API_AUDIENCE),
    ) {
        return Ok(err.into_response());
    }

    let Some(service_id) = service_id_from_subject(&claims.sub) else {
        return Ok(AuthError::InvalidToken.into_response());
    };

    let allowed = if let Some(db) = &state.db {
        match crate::db::service::service_introspection_allowed(db, service_id).await {
            Ok(allowed) => allowed,
            Err(_) => {
                return Ok(
                    AuthError::DatabaseError("Service authorization failed".to_string())
                        .into_response(),
                )
            }
        }
    } else {
        false
    };

    if !allowed {
        return Ok(AuthError::Forbidden.into_response());
    }

    Ok(next.run(request).await)
}

/// 服务 token introspect：需要 service 角色和 read scope
pub async fn service_read_authorization_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = match request.extensions().get::<ServiceClaims>() {
        Some(claims) => claims,
        None => return Ok(AuthError::Unauthorized.into_response()),
    };

    if let Err(err) = ensure_service_claims(claims, Some("read"), None) {
        return Ok(err.into_response());
    }

    let Some(service_id) = service_id_from_subject(&claims.sub) else {
        return Ok(AuthError::InvalidToken.into_response());
    };

    let allowed = if let Some(db) = &state.db {
        match crate::db::service::service_introspection_allowed(db, service_id).await {
            Ok(allowed) => allowed,
            Err(_) => {
                return Ok(
                    AuthError::DatabaseError("Service authorization failed".to_string())
                        .into_response(),
                )
            }
        }
    } else {
        false
    };

    if !allowed {
        return Ok(AuthError::Forbidden.into_response());
    }

    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::authenticated_boundary_context;
    use crate::api_registry::AccessType;
    use axum::http::Method;

    #[test]
    fn admin_registry_routes_use_admin_boundary_context() {
        assert_eq!(
            authenticated_boundary_context(&Method::GET, "/v1/admin/users"),
            (Some(AccessType::Admin), Some("admin"))
        );
        assert_eq!(
            authenticated_boundary_context(&Method::GET, "/api/rbac/roles"),
            (Some(AccessType::Admin), Some("admin"))
        );
        assert_eq!(
            authenticated_boundary_context(&Method::GET, "/v1/admin/refresh-sessions"),
            (Some(AccessType::Admin), Some("admin"))
        );
    }

    #[test]
    fn user_and_legacy_routes_keep_authenticated_client_boundary() {
        assert_eq!(
            authenticated_boundary_context(&Method::POST, "/v1/user/change-password"),
            (Some(AccessType::User), Some("client"))
        );
        assert_eq!(
            authenticated_boundary_context(&Method::GET, "/v1/unknown-legacy-route"),
            (Some(AccessType::Authenticated), Some("client"))
        );
    }
}
