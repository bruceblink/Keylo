use crate::db::service as svc_db;
use crate::errors::{is_unique_violation, AuthError};
use crate::handlers::service_token::{audit_service_event, service_token_claims_are_active};
use crate::models::service::{
    IntrospectRequest, IntrospectResponse, RegisterServiceRequest, RotateServiceSecretRequest,
    ServiceInfo, UpdateServiceRequest,
};
use crate::models::Claims;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub use crate::handlers::service_token::{
    decode_service_token, decode_service_token_for_audience, machine_service_token,
    mint_service_token, service_token, validate_certificate_bound_service_token,
};

/// POST /v1/service/introspect
/// Token 内省：验证服务 Token 并返回其 Claims（遵循 RFC 7662）
/// 此端点本身也需要合法的服务 Token 才能访问（由 service_auth_middleware 保护）
pub async fn service_introspect(
    State(state): State<AppState>,
    Json(payload): Json<IntrospectRequest>,
) -> Json<IntrospectResponse> {
    if payload.token.is_empty() {
        return Json(IntrospectResponse::inactive());
    }

    match decode_service_token(&state, &payload.token) {
        Ok(claims) => {
            // 检查 Token 是否在黑名单
            if let Some(db) = &state.db {
                if crate::db::is_token_blacklisted(db, &payload.token)
                    .await
                    .unwrap_or(true)
                    || !service_token_claims_are_active(db, &claims).await
                {
                    return Json(IntrospectResponse::inactive());
                }
            }
            Json(IntrospectResponse::from_claims(&claims))
        }
        Err(_) => Json(IntrospectResponse::inactive()),
    }
}

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

/// GET /v1/admin/services
pub async fn list_services(
    State(state): State<AppState>,
    Query(query): Query<ServiceListQuery>,
) -> Result<Json<Value>, AuthError> {
    let db = require_db(&state)?;
    if query
        .scope_kind
        .as_deref()
        .is_some_and(|scope| !matches!(scope, "platform" | "organization"))
    {
        return Err(AuthError::InvalidRequest(
            "scope_kind must be platform or organization".to_string(),
        ));
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);
    let (services, has_more) = svc_db::list_service_clients_filtered_page(
        db,
        query.organization_id.as_deref(),
        query.scope_kind.as_deref(),
        query.active,
        limit,
        offset,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "services": services,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

#[derive(Debug, Deserialize)]
pub struct ServiceListQuery {
    pub organization_id: Option<String>,
    pub scope_kind: Option<String>,
    pub active: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// POST /v1/admin/services
pub async fn register_service(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<RegisterServiceRequest>,
) -> Result<Json<Value>, AuthError> {
    if payload.service_id.trim().is_empty()
        || payload.service_secret.trim().is_empty()
        || payload.name.trim().is_empty()
    {
        return Err(AuthError::MissingCredentials);
    }
    if payload
        .token_ttl_seconds
        .is_some_and(|ttl| ttl <= 0 || ttl > state.config.refresh_token_expiry_seconds)
    {
        return Err(AuthError::InvalidRequest(format!(
            "token_ttl_seconds must be between 1 and {}",
            state.config.refresh_token_expiry_seconds
        )));
    }
    let allowed_scopes = normalize_list("allowed_scopes", payload.allowed_scopes, false)?;
    let allowed_audiences = normalize_list("allowed_audiences", payload.allowed_audiences, true)?;

    let db = require_db(&state)?;
    let integration_type = normalized_or_default(payload.integration_type.as_deref(), "internal");
    let owner = payload.owner.as_deref().and_then(non_empty_trimmed);
    let contact = payload.contact.as_deref().and_then(non_empty_trimmed);
    let organization_id = payload.organization_id.as_deref().map(str::trim);
    if organization_id.is_some_and(str::is_empty) {
        return Err(AuthError::InvalidRequest(
            "organization_id must not be blank when supplied".to_string(),
        ));
    }

    svc_db::create_service_client_with_certificate_requirement(
        db,
        svc_db::CreateServiceClientParams {
            service_id: &payload.service_id,
            service_secret: &payload.service_secret,
            name: &payload.name,
            description: payload.description.as_deref(),
            organization_id,
            allowed_scopes: &allowed_scopes,
            allowed_audiences: &allowed_audiences,
            integration_type: &integration_type,
            introspection_allowed: payload.introspection_allowed.unwrap_or(true),
            token_ttl_seconds: payload.token_ttl_seconds,
            owner: owner.as_deref(),
            contact: contact.as_deref(),
        },
        payload.certificate_auth_required,
    )
    .await
    .map_err(|e| {
        if is_unique_violation(e.as_ref()) {
            AuthError::Conflict(format!(
                "Service client '{}' already exists; choose a different service_id or update the existing service.",
                payload.service_id
            ))
        } else if e
            .to_string()
            .contains("organization_service_client_context_inactive")
        {
            AuthError::InvalidRequest(
                "organization_id must reference an active organization".to_string(),
            )
        } else {
            AuthError::DatabaseError(e.to_string())
        }
    })?;

    audit_service_event(
        &state,
        "service.registered",
        Some(&claims.sub),
        Some(&format!(
            "name={}, scope_kind={}, organization_id={}",
            payload.name,
            if organization_id.is_some() {
                svc_db::SERVICE_CLIENT_SCOPE_ORGANIZATION
            } else {
                svc_db::SERVICE_CLIENT_SCOPE_PLATFORM
            },
            organization_id.unwrap_or("-")
        )),
    )
    .await;

    Ok(Json(json!({
        "service_id": payload.service_id,
        "scope_kind": if organization_id.is_some() {
            svc_db::SERVICE_CLIENT_SCOPE_ORGANIZATION
        } else {
            svc_db::SERVICE_CLIENT_SCOPE_PLATFORM
        },
        "organization_id": organization_id,
        "message": "Service registered successfully"
    })))
}

/// PUT /v1/admin/services/{service_id}
pub async fn update_service(
    claims: Claims,
    State(state): State<AppState>,
    Path(service_id): Path<String>,
    Json(payload): Json<UpdateServiceRequest>,
) -> Result<Json<Value>, AuthError> {
    let db = require_db(&state)?;
    if payload
        .token_ttl_seconds
        .is_some_and(|ttl| ttl <= 0 || ttl > state.config.refresh_token_expiry_seconds)
    {
        return Err(AuthError::InvalidRequest(format!(
            "token_ttl_seconds must be between 1 and {}",
            state.config.refresh_token_expiry_seconds
        )));
    }
    let integration_type = payload
        .integration_type
        .as_deref()
        .and_then(non_empty_trimmed);
    let allowed_scopes = payload
        .allowed_scopes
        .map(|values| normalize_list("allowed_scopes", values, false))
        .transpose()?;
    let allowed_audiences = payload
        .allowed_audiences
        .map(|values| normalize_list("allowed_audiences", values, true))
        .transpose()?;
    let owner = payload.owner.as_deref().and_then(non_empty_trimmed);
    let contact = payload.contact.as_deref().and_then(non_empty_trimmed);

    let updated = svc_db::update_service_client_with_certificate_requirement(
        db,
        svc_db::UpdateServiceClientParams {
            service_id: &service_id,
            name: payload.name.as_deref(),
            description: payload.description.as_deref(),
            allowed_scopes: allowed_scopes.as_deref(),
            allowed_audiences: allowed_audiences.as_deref(),
            active: payload.active,
            integration_type: integration_type.as_deref(),
            introspection_allowed: payload.introspection_allowed,
            token_ttl_seconds: payload.token_ttl_seconds,
            owner: owner.as_deref(),
            contact: contact.as_deref(),
        },
        payload.certificate_auth_required,
    )
    .await
    .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    if !updated {
        return Err(AuthError::NotFound);
    }

    audit_service_event(&state, "service.updated", Some(&claims.sub), None).await;

    Ok(Json(json!({ "message": "Service updated successfully" })))
}

/// POST /v1/admin/services/{service_id}/rotate-secret
pub async fn rotate_service_secret(
    claims: Claims,
    State(state): State<AppState>,
    Path(service_id): Path<String>,
    Json(payload): Json<RotateServiceSecretRequest>,
) -> Result<Json<Value>, AuthError> {
    let db = require_db(&state)?;

    let provided_secret = payload
        .new_secret
        .as_deref()
        .filter(|secret| !secret.trim().is_empty());
    let generated_secret = provided_secret.is_none();
    let new_secret = provided_secret
        .map(str::to_string)
        .unwrap_or_else(svc_db::generate_service_secret);

    let rotated = svc_db::rotate_service_secret(db, &service_id, &new_secret)
        .await
        .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    if !rotated {
        return Err(AuthError::NotFound);
    }

    audit_service_event(&state, "service.secret.rotated", Some(&claims.sub), None).await;

    let mut response = json!({
        "service_id": service_id,
        "message": "Service secret rotated successfully",
        "secret_generated": generated_secret
    });
    if generated_secret {
        response["new_secret"] = json!(new_secret);
    }

    Ok(Json(response))
}

/// GET /v1/admin/services/{service_id}
pub async fn get_service(
    State(state): State<AppState>,
    Path(service_id): Path<String>,
) -> Result<Json<ServiceInfo>, AuthError> {
    let db = require_db(&state)?;

    let service = svc_db::get_service_client(db, &service_id)
        .await
        .map_err(|e| AuthError::DatabaseError(e.to_string()))?
        .ok_or(AuthError::NotFound)?;

    Ok(Json(service))
}

fn non_empty_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn normalized_or_default(value: Option<&str>, default: &str) -> String {
    value
        .and_then(non_empty_trimmed)
        .unwrap_or_else(|| default.to_string())
}

fn normalize_list(
    field_name: &str,
    values: Vec<String>,
    allow_wildcard: bool,
) -> Result<Vec<String>, AuthError> {
    let mut normalized = BTreeSet::new();

    for value in values {
        let item = value.trim();
        if item.is_empty() {
            return Err(AuthError::InvalidRequest(format!(
                "{} must not contain empty values",
                field_name
            )));
        }
        if item.split_whitespace().count() != 1 {
            return Err(AuthError::InvalidRequest(format!(
                "{} values must not contain whitespace",
                field_name
            )));
        }
        if item == "*" && !allow_wildcard {
            return Err(AuthError::InvalidRequest(format!(
                "{} does not allow wildcard values",
                field_name
            )));
        }

        normalized.insert(item.to_string());
    }

    if normalized.is_empty() {
        return Err(AuthError::InvalidRequest(format!(
            "{} must contain at least one value",
            field_name
        )));
    }

    Ok(normalized.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_list_trims_deduplicates_and_sorts_values() {
        let values = vec![
            " write ".to_string(),
            "read".to_string(),
            "write".to_string(),
        ];

        let normalized = normalize_list("allowed_scopes", values, false).unwrap();

        assert_eq!(normalized, vec!["read".to_string(), "write".to_string()]);
    }

    #[test]
    fn normalize_list_rejects_empty_values() {
        let err =
            normalize_list("allowed_scopes", vec!["read".into(), " ".into()], false).unwrap_err();

        assert!(matches!(err, AuthError::InvalidRequest(_)));
    }

    #[test]
    fn normalize_list_rejects_scope_wildcard() {
        let err = normalize_list("allowed_scopes", vec!["*".into()], false).unwrap_err();

        assert!(matches!(err, AuthError::InvalidRequest(_)));
    }

    #[test]
    fn normalize_list_allows_audience_wildcard() {
        let normalized = normalize_list("allowed_audiences", vec!["*".into()], true).unwrap();

        assert_eq!(normalized, vec!["*".to_string()]);
    }
}
