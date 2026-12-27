//! Platform and organization administration for registered OIDC clients.

use super::database;
use crate::{
    errors::{is_unique_violation, AuthError},
    models::{
        validate_grant_types, validate_oidc_client_registration, validate_oidc_scopes,
        validate_redirect_uris, Claims, CreateOidcClientRequest, OidcClientListQuery,
        RotateClientSecretRequest, UpdateOidcClientRequest, OIDC_CLIENT_SCOPE_ORGANIZATION,
    },
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::json;

/// Register an OIDC relying party after applying redirect URI and client-type security rules.
pub async fn create_client(
    State(state): State<AppState>,
    Json(request): Json<CreateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    validate_oidc_client_registration(&request).map_err(AuthError::InvalidRequest)?;
    match crate::db::create_oidc_client(database(&state)?, &request).await {
        Ok(client) => Ok(Json(json!({"success": true, "data": client}))),
        Err(error) if is_unique_violation(error.as_ref()) => Err(AuthError::Conflict(
            "OIDC client_id already exists".to_string(),
        )),
        Err(error) => Err(AuthError::DatabaseError(error.to_string())),
    }
}

pub async fn list_clients(
    State(state): State<AppState>,
    Query(params): Query<OidcClientListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let db = database(&state)?;
    let has_explicit_pagination = params.limit.is_some() || params.offset.is_some();
    let requested_limit = params.limit.unwrap_or(50).clamp(1, 200);
    let requested_offset = params.offset.unwrap_or(0).max(0);
    let (clients, has_more, limit, offset) = if has_explicit_pagination {
        let (clients, has_more) =
            crate::db::list_oidc_clients_page(db, requested_limit, requested_offset)
                .await
                .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        (clients, has_more, requested_limit, requested_offset)
    } else {
        let clients = crate::db::list_oidc_clients(db)
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        let count = clients.len() as i64;
        (clients, false, count, 0)
    };
    Ok(Json(json!({
        "success": true,
        "data": clients,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

/// Return only a platform-scoped client from the platform administration surface.
pub async fn get_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let client = crate::db::get_platform_oidc_client(database(&state)?, &client_id)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Update metadata only; client type and secrets remain immutable until explicit rotation is added.
pub async fn update_client(
    claims: Claims,
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Json(request): Json<UpdateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    if let Some(redirect_uris) = &request.redirect_uris {
        validate_redirect_uris(redirect_uris).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(grant_types) = &request.grant_types {
        validate_grant_types(grant_types).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(scopes) = &request.scopes {
        validate_oidc_scopes(scopes).map_err(AuthError::InvalidRequest)?;
    }
    let client =
        crate::db::update_oidc_client(database(&state)?, &client_id, &request, Some(&claims.sub))
            .await
            .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    client
        .map(|value| Json(json!({"success": true, "data": value})))
        .ok_or(AuthError::NotFound)
}

/// Rotate a confidential OIDC client secret without exposing any stored credential material.
pub async fn rotate_client_secret(
    claims: Claims,
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Json(request): Json<RotateClientSecretRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let new_secret = request
        .new_secret
        .as_deref()
        .filter(|secret| secret.trim().len() >= 16)
        .ok_or_else(|| {
            AuthError::InvalidRequest("new_secret must contain at least 16 characters".to_string())
        })?;
    let rotated = crate::db::rotate_oidc_client_secret(database(&state)?, &client_id, new_secret)
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
    if !rotated {
        return Err(AuthError::NotFound);
    }
    if let Err(error) = crate::db::create_audit_log(
        database(&state)?,
        "admin.oidc.client.secret_rotated",
        Some(&claims.sub),
        Some(&format!("client_id={client_id}")),
    )
    .await
    {
        tracing::warn!(%error, "Failed to audit platform OIDC client secret rotation");
    }
    Ok(Json(
        json!({"success": true, "message": "OIDC client secret rotated"}),
    ))
}

fn map_delegated_oidc_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        "organization_oidc_client_context_inactive"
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
            AuthError::Conflict("OIDC client_id already exists".to_string())
        }
        _ => AuthError::DatabaseError(message),
    }
}

/// Record tenant client administration without allowing audit availability to change an idempotent result.
async fn audit_organization_oidc_event(
    db: &sqlx::PgPool,
    event_type: &str,
    actor: &str,
    organization_id: &str,
    client_id: &str,
) {
    if let Err(error) = crate::db::create_audit_log(
        db,
        event_type,
        Some(actor),
        Some(&format!(
            "organization_id={organization_id}, client_id={client_id}"
        )),
    )
    .await
    {
        tracing::warn!(event_type, error = %error, "Failed to audit organization OIDC client operation");
    }
}

/// List clients after matching the signed tenant context and live owner/admin membership.
pub async fn list_organization_clients(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(params): Query<OidcClientListQuery>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let db = database(&state)?;
    let has_explicit_pagination = params.limit.is_some() || params.offset.is_some();
    let requested_limit = params.limit.unwrap_or(50).clamp(1, 200);
    let requested_offset = params.offset.unwrap_or(0).max(0);
    let (clients, has_more, limit, offset) = if has_explicit_pagination {
        let (clients, has_more) = crate::db::list_oidc_clients_in_organization_page_as_manager(
            db,
            &organization_id,
            &actor.id,
            requested_limit,
            requested_offset,
        )
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        (clients, has_more, requested_limit, requested_offset)
    } else {
        let clients = crate::db::list_oidc_clients_in_organization_as_manager(
            db,
            &organization_id,
            &actor.id,
        )
        .await
        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
        let count = clients.len() as i64;
        (clients, false, count, 0)
    };
    Ok(Json(json!({
        "success": true,
        "data": clients,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

/// Register a client in the path organization; the request body cannot select another scope.
pub async fn create_organization_client(
    claims: Claims,
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Json(request): Json<CreateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    validate_oidc_client_registration(&request).map_err(AuthError::InvalidRequest)?;
    let db = database(&state)?;
    let client = crate::db::create_oidc_client_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &request,
    )
    .await
    .map_err(map_delegated_oidc_error)?;
    if client.scope_kind != OIDC_CLIENT_SCOPE_ORGANIZATION
        || client.organization_id.as_deref() != Some(organization_id.as_str())
    {
        return Err(AuthError::DatabaseError(
            "OIDC client was persisted outside the requested organization".to_string(),
        ));
    }
    audit_organization_oidc_event(
        db,
        "organization.oidc_client.created",
        &claims.sub,
        &organization_id,
        &client.client_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Read only a client stored in the caller's active organization.
pub async fn get_organization_client(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, client_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    let client = crate::db::get_oidc_client_in_organization_as_manager(
        database(&state)?,
        &organization_id,
        &actor.id,
        &client_id,
    )
    .await
    .map_err(|error| AuthError::DatabaseError(error.to_string()))?
    .ok_or(AuthError::NotFound)?;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Update mutable tenant client metadata while preserving its persisted organization scope.
pub async fn update_organization_client(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, client_id)): Path<(String, String)>,
    Json(request): Json<UpdateOidcClientRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    if let Some(redirect_uris) = &request.redirect_uris {
        validate_redirect_uris(redirect_uris).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(grant_types) = &request.grant_types {
        validate_grant_types(grant_types).map_err(AuthError::InvalidRequest)?;
    }
    if let Some(scopes) = &request.scopes {
        validate_oidc_scopes(scopes).map_err(AuthError::InvalidRequest)?;
    }
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = database(&state)?;
    let client = crate::db::update_oidc_client_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &client_id,
        &request,
        Some(&claims.sub),
    )
    .await
    .map_err(map_delegated_oidc_error)?
    .ok_or(AuthError::NotFound)?;
    audit_organization_oidc_event(
        db,
        "organization.oidc_client.updated",
        &claims.sub,
        &organization_id,
        &client_id,
    )
    .await;
    Ok(Json(json!({"success": true, "data": client})))
}

/// Rotate an organization client secret after live manager and MFA checks.
pub async fn rotate_organization_client_secret(
    claims: Claims,
    State(state): State<AppState>,
    Path((organization_id, client_id)): Path<(String, String)>,
    Json(request): Json<RotateClientSecretRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let new_secret = request
        .new_secret
        .as_deref()
        .filter(|secret| secret.trim().len() >= 16)
        .ok_or_else(|| {
            AuthError::InvalidRequest("new_secret must contain at least 16 characters".to_string())
        })?;
    let actor =
        crate::routes::organization::require_delegated_manager(&state, &claims, &organization_id)
            .await?;
    crate::routes::organization::require_delegated_mfa(&state, &claims).await?;
    let db = database(&state)?;
    let rotated = crate::db::rotate_oidc_client_secret_as_organization_manager(
        db,
        &organization_id,
        &actor.id,
        &client_id,
        new_secret,
    )
    .await
    .map_err(map_delegated_oidc_error)?;
    if !rotated {
        return Err(AuthError::NotFound);
    }
    audit_organization_oidc_event(
        db,
        "organization.oidc_client.secret_rotated",
        &claims.sub,
        &organization_id,
        &client_id,
    )
    .await;
    Ok(Json(
        json!({"success": true, "message": "OIDC client secret rotated"}),
    ))
}
