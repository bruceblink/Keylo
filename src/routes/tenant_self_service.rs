use axum::{extract::State, response::Json, routing::get, Router};
use serde_json::json;

use crate::{
    errors::AuthError,
    models::{Claims, Principal, TenantSelfServiceUpdateRequest},
    state::AppState,
};

pub fn tenant_self_service_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/tenant/self",
        get(get_tenant_self_service).patch(update_tenant_self_service),
    )
}

fn require_organization_id(claims: &Claims) -> Result<&str, AuthError> {
    if claims.token_type != "access" || claims.principal_type.as_deref() != Some("user") {
        return Err(AuthError::Forbidden);
    }
    claims
        .organization_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(AuthError::Forbidden)
}

async fn resolve_member_principal(
    state: &AppState,
    claims: &Claims,
    organization_id: &str,
) -> Result<Principal, AuthError> {
    let user_id = claims.uid.as_deref().ok_or(AuthError::InvalidToken)?;
    let principal_id = claims
        .principal_id
        .as_deref()
        .ok_or(AuthError::InvalidToken)?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    if claims.organization_id.as_deref() != Some(organization_id) {
        return Err(AuthError::Forbidden);
    }
    let principal = crate::db::get_principal_by_id(db, principal_id)
        .await
        .map_err(|_| AuthError::DatabaseError("Failed to resolve principal".to_owned()))?
        .ok_or(AuthError::InvalidToken)?;
    if principal.principal_type != "user" || principal.ref_id != user_id || !principal.active {
        return Err(AuthError::Forbidden);
    }
    let user = crate::db::get_user_by_id(db, user_id)
        .await
        .map_err(|_| AuthError::DatabaseError("Failed to resolve user".to_owned()))?
        .ok_or(AuthError::InvalidToken)?;
    if !user.active {
        return Err(AuthError::Forbidden);
    }
    Ok(principal)
}

fn map_tenant_self_service_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "tenant_context_principal_required"
        | "tenant_context_tenant_required"
        | "tenant_context_tenant_not_found"
        | "tenant_context_tenant_not_active"
        | "tenant_context_membership_required"
        | "tenant_context_organization_not_found"
        | "tenant_context_scope_mismatch"
        | "organization_not_found"
        | "organization_not_active"
        | "organization_manager_principal_not_found"
        | "organization_manager_membership_not_found"
        | "organization_manager_membership_not_active"
        | "organization_manager_principal_inactive"
        | "organization_manager_requires_user_principal"
        | "organization_manager_user_not_found"
        | "organization_manager_user_class_invalid"
        | "organization_manager_role_required"
        | "tenant_self_service_not_found" => AuthError::Forbidden,
        "tenant_self_service_name_required" | "tenant_self_service_name_invalid" => {
            AuthError::InvalidRequest(message)
        }
        _ => AuthError::DatabaseError(message),
    }
}

async fn get_tenant_self_service(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let organization_id = require_organization_id(&claims)?;
    let principal = resolve_member_principal(&state, &claims, organization_id).await?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let profile = crate::db::get_tenant_self_service_profile(db, organization_id, &principal.id)
        .await
        .map_err(map_tenant_self_service_error)?;
    Ok(Json(json!({"success": true, "data": profile})))
}

async fn update_tenant_self_service(
    claims: Claims,
    State(state): State<AppState>,
    axum::Json(request): axum::Json<TenantSelfServiceUpdateRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let organization_id = require_organization_id(&claims)?;
    let principal =
        crate::routes::organization::require_delegated_manager(&state, &claims, organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let profile =
        crate::db::update_tenant_self_service_profile(db, organization_id, &principal.id, &request)
            .await
            .map_err(map_tenant_self_service_error)?;
    Ok(Json(json!({"success": true, "data": profile})))
}
