use axum::{
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use serde_json::json;

use crate::{db::user_has_permission, models::Claims, state::AppState};

/// Resolve operation permissions for registered administrative write routes.
pub fn admin_permission_for_request(method: &Method, path: &str) -> Option<&'static str> {
    let segments = path.trim_matches('/').split('/').collect::<Vec<_>>();
    if segments.starts_with(&["api", "rbac"]) {
        return rbac_permission(method, &segments[2..]);
    }
    if segments.starts_with(&["v1", "admin", "organizations"]) {
        return organization_permission(method, &segments[3..]);
    }
    None
}

fn rbac_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["roles"] if *method == Method::POST => Some("admin.rbac.roles.write"),
        ["roles", _] if *method == Method::PUT || *method == Method::DELETE => {
            Some("admin.rbac.roles.write")
        }
        ["roles", _, "changes", _, "revert"] if *method == Method::POST => {
            Some("admin.rbac.roles.write")
        }
        ["permissions"] if *method == Method::POST => Some("admin.rbac.permissions.write"),
        ["permissions", _] if *method == Method::PUT || *method == Method::DELETE => {
            Some("admin.rbac.permissions.write")
        }
        ["permissions", _, "changes", _, "revert"] if *method == Method::POST => {
            Some("admin.rbac.permissions.write")
        }
        ["users", _, "roles"] if *method == Method::POST => Some("admin.rbac.bindings.write"),
        ["users", _, "roles", "batch"] if *method == Method::POST => {
            Some("admin.rbac.bindings.write")
        }
        ["users", _, "roles", _] if *method == Method::DELETE => Some("admin.rbac.bindings.write"),
        ["roles", _, "permissions"] if *method == Method::POST => Some("admin.rbac.bindings.write"),
        ["roles", _, "permissions", "batch"] if *method == Method::POST => {
            Some("admin.rbac.bindings.write")
        }
        ["roles", _, "permissions", _] if *method == Method::DELETE => {
            Some("admin.rbac.bindings.write")
        }
        _ => None,
    }
}

fn organization_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::POST => Some("platform.organizations.write"),
        [organization_id, "status"] if !organization_id.is_empty() && *method == Method::PUT => {
            Some("platform.organizations.write")
        }
        [organization_id, "memberships", principal_id]
            if !organization_id.is_empty()
                && !principal_id.is_empty()
                && *method == Method::PUT =>
        {
            Some("platform.organizations.memberships.write")
        }
        _ => None,
    }
}

/// 权限检查中间件
pub async fn require_permission(
    State(state): State<AppState>,
    required_permission: String,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let user_id = claims.uid.as_deref().unwrap_or(&claims.sub);

    let db = match state.db.as_deref() {
        Some(db) => db,
        None => {
            let body = Json(json!({
                "success": false,
                "error": "Database not initialized",
            }));
            let response = (StatusCode::INTERNAL_SERVER_ERROR, body).into_response();
            return Ok(response);
        }
    };

    // 检查用户是否有所需权限
    match user_has_permission(db, user_id, &required_permission).await {
        Ok(true) => Ok(next.run(request).await),
        Ok(false) => {
            let body = Json(json!({
                "success": false,
                "error": format!("Insufficient permissions. Required: {}", required_permission)
            }));
            let response = (StatusCode::FORBIDDEN, body).into_response();
            Ok(response)
        }
        Err(_) => {
            let body = Json(json!({
                "success": false,
                "error": "Internal server error"
            }));
            let response = (StatusCode::INTERNAL_SERVER_ERROR, body).into_response();
            Ok(response)
        }
    }
}

/// 创建需要特定权限的中间件
#[allow(clippy::type_complexity)]
pub fn permission_middleware(
    permission: &str,
) -> impl Fn(
    State<AppState>,
    Request<Body>,
    Next,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response, StatusCode>> + Send>,
> + Clone {
    let permission = permission.to_string();
    move |state, request, next| {
        let permission = permission.clone();
        Box::pin(require_permission(state, permission, request, next))
    }
}

#[cfg(test)]
mod operation_permission_tests {
    use super::admin_permission_for_request;
    use axum::http::Method;

    #[test]
    fn maps_registered_rbac_writes() {
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/api/rbac/roles"),
            Some("admin.rbac.roles.write")
        );
        assert_eq!(
            admin_permission_for_request(&Method::DELETE, "/api/rbac/users/u/roles/r"),
            Some("admin.rbac.bindings.write")
        );
        assert_eq!(
            admin_permission_for_request(&Method::GET, "/api/rbac/roles"),
            None
        );
    }

    #[test]
    fn maps_registered_organization_writes_and_rejects_method_mismatch() {
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/v1/admin/organizations"),
            Some("platform.organizations.write")
        );
        assert_eq!(
            admin_permission_for_request(
                &Method::PUT,
                "/v1/admin/organizations/org/memberships/principal"
            ),
            Some("platform.organizations.memberships.write")
        );
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/v1/admin/organizations/org/status"),
            None
        );
    }
}
