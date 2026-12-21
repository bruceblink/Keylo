use crate::db::service as svc_db;
use crate::errors::{is_unique_violation, AuthError};
use crate::handlers::auth::{extract_client_ip, PeerAddr};
use crate::models::service::{
    IntrospectRequest, IntrospectResponse, RegisterServiceRequest, RotateServiceSecretRequest,
    ServiceClaims, ServiceInfo, ServiceTokenRequest, ServiceTokenResponse, UpdateServiceRequest,
};
use crate::models::Claims;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use uuid::Uuid;

/// POST /v1/service/token
/// 服务间认证：使用 service_id + service_secret 换取短期 JWT
pub async fn service_token(
    State(state): State<AppState>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(payload): Json<ServiceTokenRequest>,
) -> Result<Json<ServiceTokenResponse>, AuthError> {
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    let client_ip_hash = service_token_digest(&client_ip);
    let service_id_hash = service_token_digest(&payload.service_id);
    let global_rate_key = format!("service-token:ip:{client_ip_hash}");
    let scoped_rate_key = format!("service-token:ip:{client_ip_hash}:service:{service_id_hash}");
    let service_actor =
        (!payload.service_id.trim().is_empty()).then_some(payload.service_id.as_str());

    if !state
        .allow_auth_request(
            &global_rate_key,
            state.config.auth_rate_limit_window_seconds,
            state.config.auth_global_rate_limit_max_requests,
        )
        .await
    {
        state.runtime_metrics.rate_limit_rejection_observed();
        let detail = service_token_audit_detail(
            &client_ip_hash,
            "Service token request rate limit exceeded",
        );
        audit_service_event(
            &state,
            "service.token.rate_limited.global",
            service_actor,
            Some(&detail),
        )
        .await;
        return Err(AuthError::TooManyRequests);
    }

    if !state
        .allow_auth_request(
            &scoped_rate_key,
            state.config.auth_rate_limit_window_seconds,
            state.config.auth_rate_limit_max_requests,
        )
        .await
    {
        state.runtime_metrics.rate_limit_rejection_observed();
        let detail = service_token_audit_detail(
            &client_ip_hash,
            "Service token request rate limit exceeded",
        );
        audit_service_event(
            &state,
            "service.token.rate_limited",
            service_actor,
            Some(&detail),
        )
        .await;
        return Err(AuthError::TooManyRequests);
    }

    if payload.service_id.trim().is_empty() || payload.service_secret.trim().is_empty() {
        return Err(AuthError::MissingCredentials);
    }

    let failure_key = format!("service-token:failure:{service_id_hash}");
    if state.is_login_locked(&failure_key).await? {
        let detail = service_token_audit_detail(
            &client_ip_hash,
            "Service token login is locked due to repeated failures",
        );
        audit_service_event(&state, "service.token.locked", service_actor, Some(&detail)).await;
        return Err(AuthError::TooManyRequests);
    }

    // 优先从数据库验证凭证
    if let Some(db) = &state.db {
        let result =
            svc_db::verify_service_credentials(db, &payload.service_id, &payload.service_secret)
                .await
                .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

        match result {
            svc_db::ServiceCredentialVerification::NotAuthorized => {
                state
                    .record_login_failure(
                        &failure_key,
                        state.config.max_failed_login_attempts,
                        state.config.login_lockout_seconds,
                    )
                    .await?;
                let detail = service_token_audit_detail(
                    &client_ip_hash,
                    "Service client is not registered or active",
                );
                audit_service_event(
                    &state,
                    "service.token.forbidden",
                    service_actor,
                    Some(&detail),
                )
                .await;
                return Err(AuthError::ServiceClientNotAuthorized);
            }
            svc_db::ServiceCredentialVerification::WrongSecret => {
                state
                    .record_login_failure(
                        &failure_key,
                        state.config.max_failed_login_attempts,
                        state.config.login_lockout_seconds,
                    )
                    .await?;
                let detail =
                    service_token_audit_detail(&client_ip_hash, "Invalid service credentials");
                audit_service_event(&state, "service.token.failed", service_actor, Some(&detail))
                    .await;
                return Err(AuthError::WrongCredentials);
            }
            svc_db::ServiceCredentialVerification::Authorized(policy) => {
                state.clear_login_failures(&failure_key).await?;
                let granted_scopes = resolve_scopes(&payload.scope, &policy.allowed_scopes)?;
                let audience = resolve_audience(&payload.audience, &policy.allowed_audiences)?;
                let expires_in = policy
                    .token_ttl_seconds
                    .unwrap_or(state.config.service_token_expiry_seconds);
                let principal = crate::db::ensure_service_principal(db, &payload.service_id)
                    .await
                    .map_err(|e| AuthError::DatabaseError(e.to_string()))?
                    .ok_or(AuthError::ServiceClientNotAuthorized)?;
                let service_scope = svc_db::get_service_client_scope(db, &payload.service_id)
                    .await
                    .map_err(|e| AuthError::DatabaseError(e.to_string()))?
                    .ok_or(AuthError::ServiceClientNotAuthorized)?;

                if !service_scope_is_well_formed(&service_scope) {
                    return Err(AuthError::ServiceClientNotAuthorized);
                }
                let token_context_active = svc_db::service_token_context_is_active(
                    db,
                    &payload.service_id,
                    Some(&principal.id),
                    service_scope.organization_id.as_deref(),
                )
                .await
                .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
                if !token_context_active {
                    let detail = service_token_audit_detail(
                        &client_ip_hash,
                        "Service client organization context is inactive",
                    );
                    audit_service_event(
                        &state,
                        "service.token.forbidden",
                        service_actor,
                        Some(&detail),
                    )
                    .await;
                    return Err(AuthError::ServiceClientNotAuthorized);
                }

                let token = mint_service_token(
                    &state,
                    &payload.service_id,
                    Some(&principal.id),
                    service_scope.organization_id.as_deref(),
                    &granted_scopes,
                    &audience,
                    expires_in,
                )?;

                let detail = format!(
                    "scope={}, aud={}, organization_id={}, client_ip_hash={}",
                    granted_scopes.join(" "),
                    audience,
                    service_scope.organization_id.as_deref().unwrap_or("-"),
                    client_ip_hash
                );
                audit_service_event(&state, "service.token.issued", service_actor, Some(&detail))
                    .await;

                return Ok(Json(ServiceTokenResponse::new(
                    token,
                    expires_in,
                    &granted_scopes,
                )));
            }
        }
    }

    // 无数据库时不支持服务间认证
    Err(AuthError::DatabaseError(
        "Database required for service authentication".to_string(),
    ))
}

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

/// Confirms that a service token still names the same live service boundary.
///
/// This makes organization disable and service-membership suspension effective
/// immediately instead of waiting for the short-lived JWT to expire.
async fn service_token_claims_are_active(db: &sqlx::PgPool, claims: &ServiceClaims) -> bool {
    let Some(service_id) = claims.sub.strip_prefix("service:") else {
        return false;
    };
    svc_db::service_token_context_is_active(
        db,
        service_id,
        claims.principal_id.as_deref(),
        claims.organization_id.as_deref(),
    )
    .await
    .unwrap_or(false)
}

/// Rejects impossible persisted scope combinations before they become JWT claims.
///
/// The database CHECK is the authoritative guard, but this explicit boundary
/// keeps a corrupted or partially migrated record from silently minting a
/// token with a misleading organization context.
fn service_scope_is_well_formed(scope: &svc_db::ServiceClientScope) -> bool {
    matches!(
        (scope.scope_kind.as_str(), scope.organization_id.as_deref()),
        (svc_db::SERVICE_CLIENT_SCOPE_PLATFORM, None)
            | (svc_db::SERVICE_CLIENT_SCOPE_ORGANIZATION, Some(_))
    )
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

    svc_db::create_service_client(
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

    let updated = svc_db::update_service_client(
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

// ─── 内部工具函数 ─────────────────────────────────────────────────────────────

/// 签发服务 JWT
pub fn mint_service_token(
    state: &AppState,
    service_id: &str,
    principal_id: Option<&str>,
    organization_id: Option<&str>,
    scopes: &[String],
    audience: &str,
    expires_in: i64,
) -> Result<String, AuthError> {
    let now = Utc::now().timestamp();
    let exp = now + expires_in;

    let claims = ServiceClaims {
        sub: format!("service:{}", service_id),
        principal_id: principal_id.map(str::to_string),
        principal_type: Some("service".to_string()),
        organization_id: organization_id.map(str::to_string),
        iss: state.config.jwt_issuer.clone(),
        aud: audience.to_string(),
        scope: scopes.to_vec(),
        role: Some("service".to_string()),
        token_type: "service_access".to_string(),
        exp,
        iat: now,
        jti: Uuid::new_v4().to_string(),
    };

    state.jwt_keys.sign_token(&claims)
}

/// 解码并验证服务 Token（不检查 aud，允许任意 audience）
pub fn decode_service_token(state: &AppState, token: &str) -> Result<ServiceClaims, AuthError> {
    state.jwt_keys.decode_service_token(token)
}

/// 解码并验证服务 Token，同时在 JWT 层强制校验 audience（防御纵深）
pub fn decode_service_token_for_audience(
    state: &AppState,
    token: &str,
    expected_audience: &str,
) -> Result<ServiceClaims, AuthError> {
    state
        .jwt_keys
        .decode_service_token_for_audience(token, expected_audience)
}

/// 解析请求的 scope：必须是 allowed_scopes 的子集
fn resolve_scopes(
    requested: &Option<String>,
    allowed: &[String],
) -> Result<Vec<String>, AuthError> {
    match requested {
        None => Ok(allowed.to_vec()),
        Some(req) => {
            let requested_scopes: Vec<String> =
                req.split_whitespace().map(|s| s.to_string()).collect();
            for scope in &requested_scopes {
                if !allowed.contains(scope) {
                    return Err(AuthError::Forbidden);
                }
            }
            Ok(requested_scopes)
        }
    }
}

/// 解析请求的 audience：必须在 allowed_audiences 范围内（或为通配 "*"）
fn resolve_audience(requested: &Option<String>, allowed: &[String]) -> Result<String, AuthError> {
    let wildcard = "*".to_string();

    match requested {
        None => {
            // 未指定：若只有一个 audience 则使用它，否则用通配
            if allowed.len() == 1 {
                Ok(allowed[0].clone())
            } else if allowed.contains(&wildcard) {
                Ok(wildcard)
            } else {
                Err(AuthError::MissingCredentials)
            }
        }
        Some(aud) => {
            if allowed.contains(aud) || allowed.contains(&wildcard) {
                Ok(aud.clone())
            } else {
                Err(AuthError::Forbidden)
            }
        }
    }
}

/// Hashes request identity values before they become in-memory or Redis keys.
/// This keeps key size bounded and prevents service identifiers or IP addresses
/// from being copied into rate-limit storage.
fn service_token_digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Adds a stable, non-sensitive client-IP summary to service authentication audits.
fn service_token_audit_detail(client_ip_hash: &str, reason: &str) -> String {
    format!("{reason}; client_ip_hash={client_ip_hash}")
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

async fn audit_service_event(
    state: &AppState,
    event_type: &str,
    actor: Option<&str>,
    detail: Option<&str>,
) {
    if let Some(db) = &state.db {
        if let Err(err) = crate::db::create_audit_log(db, event_type, actor, detail).await {
            tracing::warn!("Failed to write service audit log: {}", err);
        }
    }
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

    #[test]
    fn service_token_digest_keeps_rate_limit_identity_values_private() {
        let digest = service_token_digest("service-secret-or-client-ip");

        assert_eq!(digest.len(), 64);
        assert!(!digest.contains("service-secret"));
        assert_ne!(digest, service_token_digest("another-value"));
    }

    #[test]
    fn service_token_audit_detail_contains_only_the_ip_summary() {
        let detail = service_token_audit_detail("0123456789abcdef", "Invalid service credentials");

        assert_eq!(
            detail,
            "Invalid service credentials; client_ip_hash=0123456789abcdef"
        );
        assert!(!detail.contains("service_secret"));
    }
}
