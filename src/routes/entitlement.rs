use axum::{
    extract::{Path, Query, State},
    response::Json,
    routing::{get, post, put},
    Router,
};
use serde_json::json;

use crate::{
    errors::{is_unique_violation, AuthError},
    models::{
        Claims, CreateTenantEntitlementForOrganizationRequest, CreateTenantEntitlementRequest,
        TenantEntitlementListQuery, UpdateTenantEntitlementRequest,
    },
    state::AppState,
};

pub fn entitlement_admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/entitlements", get(list_entitlements))
        .route(
            "/v1/admin/entitlements/{entitlement_id}",
            get(get_entitlement),
        )
}

/// Mounts platform entitlement writes for named human administrators.
pub fn human_admin_entitlement_mutation_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/entitlements", post(create_entitlement))
        .route(
            "/v1/admin/entitlements/{entitlement_id}",
            put(update_entitlement),
        )
}

pub fn entitlement_tenant_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/tenant/entitlements",
            get(list_current_tenant_entitlements).post(create_current_tenant_entitlement),
        )
        .route(
            "/v1/tenant/entitlements/{entitlement_id}",
            put(update_current_tenant_entitlement),
        )
}

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))
}

fn map_entitlement_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "entitlement_key_invalid"
        | "entitlement_status_invalid"
        | "entitlement_expiry_invalid"
        | "entitlement_active_requires_future_expiry" => AuthError::InvalidRequest(message),
        "entitlement_tenant_not_active" => AuthError::NotFound,
        "tenant_context_principal_required"
        | "tenant_context_organization_not_found"
        | "tenant_context_tenant_not_found"
        | "tenant_context_tenant_not_active"
        | "tenant_context_membership_required"
        | "tenant_context_scope_mismatch" => AuthError::Forbidden,
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Entitlement key already exists for this Tenant".to_owned())
        }
        _ => AuthError::DatabaseError(message),
    }
}

async fn list_entitlements(
    State(state): State<AppState>,
    Query(query): Query<TenantEntitlementListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let rows = crate::db::list_tenant_entitlements(require_db(&state)?, &query)
        .await
        .map_err(map_entitlement_error)?;
    Ok(Json(json!({"success": true, "data": rows})))
}

async fn create_entitlement(
    claims: Claims,
    State(state): State<AppState>,
    Json(request): Json<CreateTenantEntitlementRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let row = crate::db::create_tenant_entitlement(require_db(&state)?, &request, &claims.sub)
        .await
        .map_err(map_entitlement_error)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn get_entitlement(
    State(state): State<AppState>,
    Path(entitlement_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let row = crate::db::get_tenant_entitlement(require_db(&state)?, &entitlement_id)
        .await
        .map_err(map_entitlement_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn update_entitlement(
    claims: Claims,
    State(state): State<AppState>,
    Path(entitlement_id): Path<String>,
    Json(request): Json<UpdateTenantEntitlementRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let row = crate::db::update_tenant_entitlement(
        require_db(&state)?,
        &entitlement_id,
        &request,
        &claims.sub,
    )
    .await
    .map_err(map_entitlement_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn list_current_tenant_entitlements(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    if claims.token_type != "access" || claims.principal_type.as_deref() != Some("user") {
        return Err(AuthError::Forbidden);
    }
    let organization_id = claims
        .organization_id
        .as_deref()
        .ok_or(AuthError::Forbidden)?;
    let principal_id = claims
        .principal_id
        .as_deref()
        .ok_or(AuthError::InvalidToken)?;
    let rows = crate::db::list_tenant_entitlements_for_organization(
        require_db(&state)?,
        organization_id,
        principal_id,
    )
    .await
    .map_err(map_entitlement_error)?;
    Ok(Json(json!({"success": true, "data": rows})))
}

async fn create_current_tenant_entitlement(
    claims: Claims,
    State(state): State<AppState>,
    Json(request): Json<CreateTenantEntitlementForOrganizationRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let organization_id = claims
        .organization_id
        .as_deref()
        .ok_or(AuthError::Forbidden)?;
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let row = crate::db::create_tenant_entitlement_as_organization_manager(
        require_db(&state)?,
        organization_id,
        &actor.id,
        &request,
        &actor.id,
    )
    .await
    .map_err(map_entitlement_error)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn update_current_tenant_entitlement(
    claims: Claims,
    State(state): State<AppState>,
    Path(entitlement_id): Path<String>,
    Json(request): Json<UpdateTenantEntitlementRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let organization_id = claims
        .organization_id
        .as_deref()
        .ok_or(AuthError::Forbidden)?;
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let row = crate::db::update_tenant_entitlement_as_organization_manager(
        require_db(&state)?,
        organization_id,
        &actor.id,
        &entitlement_id,
        &request,
        &actor.id,
    )
    .await
    .map_err(map_entitlement_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": row})))
}
