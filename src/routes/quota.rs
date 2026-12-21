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
        Claims, CreateTenantQuotaForOrganizationRequest, CreateTenantQuotaRequest,
        QuotaOperationRequest, TenantQuotaListQuery, UpdateTenantQuotaRequest,
    },
    state::AppState,
};

pub fn quota_admin_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/quotas", get(list_quotas))
        .route("/v1/admin/quotas/{quota_id}", get(get_quota))
}

/// Mounts platform quota writes for named human administrators.
pub fn human_admin_quota_mutation_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/quotas", post(create_quota))
        .route("/v1/admin/quotas/{quota_id}", put(update_quota))
}

pub fn quota_tenant_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/tenant/quotas",
            get(list_current_tenant_quotas).post(create_current_tenant_quota),
        )
        .route(
            "/v1/tenant/quotas/{quota_id}",
            put(update_current_tenant_quota),
        )
        .route(
            "/v1/tenant/quotas/{quota_id}/consume",
            post(consume_current_tenant_quota),
        )
        .route(
            "/v1/tenant/quotas/{quota_id}/release",
            post(release_current_tenant_quota),
        )
}

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))
}

fn map_quota_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "quota_key_invalid"
        | "quota_limit_invalid"
        | "quota_amount_invalid"
        | "quota_status_invalid"
        | "quota_expiry_invalid"
        | "quota_active_requires_future_expiry"
        | "quota_limit_below_used" => AuthError::InvalidRequest(message),
        "quota_tenant_not_active" | "quota_not_found" => AuthError::NotFound,
        "quota_exceeded" => AuthError::Conflict("quota_exceeded".to_owned()),
        "quota_unavailable" => AuthError::Conflict("quota_unavailable".to_owned()),
        "quota_release_exceeds_used" => {
            AuthError::Conflict("quota_release_exceeds_used".to_owned())
        }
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
        | "organization_manager_role_required" => AuthError::Forbidden,
        _ if is_unique_violation(error.as_ref()) => {
            AuthError::Conflict("Quota key already exists for this Tenant".to_owned())
        }
        _ => AuthError::DatabaseError(message),
    }
}

async fn list_quotas(
    State(state): State<AppState>,
    Query(query): Query<TenantQuotaListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let rows = crate::db::list_tenant_quotas(require_db(&state)?, &query)
        .await
        .map_err(map_quota_error)?;
    Ok(Json(json!({"success": true, "data": rows})))
}

async fn create_quota(
    claims: Claims,
    State(state): State<AppState>,
    Json(request): Json<CreateTenantQuotaRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let row = crate::db::create_tenant_quota(require_db(&state)?, &request, &claims.sub)
        .await
        .map_err(map_quota_error)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn get_quota(
    State(state): State<AppState>,
    Path(quota_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let row = crate::db::get_tenant_quota(require_db(&state)?, &quota_id)
        .await
        .map_err(map_quota_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn update_quota(
    claims: Claims,
    State(state): State<AppState>,
    Path(quota_id): Path<String>,
    Json(request): Json<UpdateTenantQuotaRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let row = crate::db::update_tenant_quota(require_db(&state)?, &quota_id, &request, &claims.sub)
        .await
        .map_err(map_quota_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": row})))
}

fn require_tenant_claims(claims: &Claims) -> Result<(&str, &str), AuthError> {
    if claims.token_type != "access" || claims.principal_type.as_deref() != Some("user") {
        return Err(AuthError::Forbidden);
    }
    let organization_id = claims
        .organization_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(AuthError::Forbidden)?;
    let principal_id = claims
        .principal_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(AuthError::InvalidToken)?;
    Ok((organization_id, principal_id))
}

async fn list_current_tenant_quotas(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let (organization_id, principal_id) = require_tenant_claims(&claims)?;
    let rows = crate::db::list_tenant_quotas_for_organization(
        require_db(&state)?,
        organization_id,
        principal_id,
    )
    .await
    .map_err(map_quota_error)?;
    Ok(Json(json!({"success": true, "data": rows})))
}

async fn create_current_tenant_quota(
    claims: Claims,
    State(state): State<AppState>,
    Json(request): Json<CreateTenantQuotaForOrganizationRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let (organization_id, _) = require_tenant_claims(&claims)?;
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let row = crate::db::create_tenant_quota_as_organization_manager(
        require_db(&state)?,
        organization_id,
        &actor.id,
        &request,
        &actor.id,
    )
    .await
    .map_err(map_quota_error)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn update_current_tenant_quota(
    claims: Claims,
    State(state): State<AppState>,
    Path(quota_id): Path<String>,
    Json(request): Json<UpdateTenantQuotaRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let (organization_id, _) = require_tenant_claims(&claims)?;
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let row = crate::db::update_tenant_quota_as_organization_manager(
        require_db(&state)?,
        organization_id,
        &actor.id,
        &quota_id,
        &request,
        &actor.id,
    )
    .await
    .map_err(map_quota_error)?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn consume_current_tenant_quota(
    claims: Claims,
    State(state): State<AppState>,
    Path(quota_id): Path<String>,
    Json(request): Json<QuotaOperationRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let (organization_id, principal_id) = require_tenant_claims(&claims)?;
    let row = crate::db::consume_tenant_quota_for_organization(
        require_db(&state)?,
        organization_id,
        principal_id,
        &quota_id,
        &request,
        principal_id,
    )
    .await
    .map_err(map_quota_error)?;
    Ok(Json(json!({"success": true, "data": row})))
}

async fn release_current_tenant_quota(
    claims: Claims,
    State(state): State<AppState>,
    Path(quota_id): Path<String>,
    Json(request): Json<QuotaOperationRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let (organization_id, principal_id) = require_tenant_claims(&claims)?;
    let row = crate::db::release_tenant_quota_for_organization(
        require_db(&state)?,
        organization_id,
        principal_id,
        &quota_id,
        &request,
        principal_id,
    )
    .await
    .map_err(map_quota_error)?;
    Ok(Json(json!({"success": true, "data": row})))
}
