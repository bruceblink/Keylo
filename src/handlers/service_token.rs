use crate::certificate_bound_token::{verify_x5t_s256_hex_digest, CertificateThumbprint};
use crate::db::service as svc_db;
use crate::errors::AuthError;
use crate::handlers::auth::{extract_client_ip, PeerAddr};
use crate::machine_mtls::MachineMtlsConnectionInfo;
use crate::models::service::{
    CertificateConfirmation, ServiceClaims, ServiceTokenRequest, ServiceTokenResponse,
};
use crate::mtls_identity::SpiffeUriSanCandidate;
use crate::state::AppState;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use sha2::{Digest, Sha256};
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
    service_token_inner(state, payload, client_ip, None, None).await
}

/// POST /v1/machine/service-token
/// Issue a service token bound to the verified machine mTLS leaf certificate.
pub async fn machine_service_token(
    State(state): State<AppState>,
    connection: Option<Extension<MachineMtlsConnectionInfo>>,
    Json(payload): Json<ServiceTokenRequest>,
) -> Result<Json<ServiceTokenResponse>, AuthError> {
    let Some(Extension(connection)) = connection else {
        return Err(AuthError::Unauthorized);
    };
    let leaf_digest = connection.leaf_certificate_sha256().to_owned();
    let thumbprint = CertificateThumbprint::from_sha256_hex(&leaf_digest)
        .map_err(|_| AuthError::Unauthorized)?;
    let client_ip = format!("machine-cert:{leaf_digest}");
    service_token_inner(
        state,
        payload,
        client_ip,
        Some(thumbprint.as_str()),
        Some(&connection),
    )
    .await
}

async fn service_token_inner(
    state: AppState,
    payload: ServiceTokenRequest,
    client_ip: String,
    certificate_thumbprint: Option<&str>,
    certificate_connection: Option<&MachineMtlsConnectionInfo>,
) -> Result<Json<ServiceTokenResponse>, AuthError> {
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
                if policy.certificate_auth_required {
                    let Some(connection) = certificate_connection else {
                        // A certificate-required client must never fall back to
                        // the public client-secret endpoint.
                        return Err(AuthError::Forbidden);
                    };
                    let certificate_matches =
                        crate::db::machine_certificate_binding_matches_service(
                            db,
                            &payload.service_id,
                            connection.leaf_certificate_sha256(),
                            connection.candidate(),
                        )
                        .await
                        .map_err(|error| AuthError::DatabaseError(error.to_string()))?;
                    if !certificate_matches {
                        return Err(AuthError::Unauthorized);
                    }
                }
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

                let token = mint_service_token_with_binding(
                    &state,
                    ServiceTokenMintInput {
                        service_id: &payload.service_id,
                        principal_id: Some(&principal.id),
                        organization_id: service_scope.organization_id.as_deref(),
                        scopes: &granted_scopes,
                        audience: &audience,
                        expires_in,
                        certificate_thumbprint,
                    },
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

/// Confirms that a service token still names the same live service boundary.
///
/// This makes organization disable and service-membership suspension effective
/// immediately instead of waiting for the short-lived JWT to expire.
pub(crate) async fn service_token_claims_are_active(
    db: &sqlx::PgPool,
    claims: &ServiceClaims,
) -> bool {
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

/// Validate a certificate-bound service token against verified mTLS evidence.
///
/// This helper is intended for isolated resource routes. It requires the
/// expected audience and scope, an `cnf.x5t#S256` confirmation member, a live
/// service boundary, and a matching leaf digest. It never accepts a caller
/// supplied thumbprint or falls back to an unbound bearer token.
pub async fn validate_certificate_bound_service_token(
    state: &AppState,
    token: &str,
    leaf_digest: &str,
    candidate: &SpiffeUriSanCandidate,
    expected_audience: &str,
    expected_scope: &str,
) -> Result<ServiceClaims, AuthError> {
    let claims = decode_service_token_for_audience(state, token, expected_audience)?;
    if claims.token_type != "service_access"
        || !claims.scope.iter().any(|scope| scope == expected_scope)
    {
        return Err(AuthError::Forbidden);
    }
    let confirmation = claims.cnf.as_ref().ok_or(AuthError::Unauthorized)?;
    verify_x5t_s256_hex_digest(leaf_digest, &confirmation.x5t_s256)
        .map_err(|_| AuthError::Unauthorized)?;
    if let Some(db) = &state.db {
        if crate::db::is_token_blacklisted(db, token)
            .await
            .map_err(|_| AuthError::DatabaseError("Token validation failed".to_owned()))?
            || !service_token_claims_are_active(db, &claims).await
        {
            return Err(AuthError::Unauthorized);
        }
        let service_id = claims
            .sub
            .strip_prefix("service:")
            .ok_or(AuthError::Unauthorized)?;
        if svc_db::service_client_certificate_auth_required(db, service_id)
            .await
            .map_err(|_| {
                AuthError::DatabaseError("Service certificate policy lookup failed".to_owned())
            })?
            && !crate::db::machine_certificate_binding_matches_service(
                db,
                service_id,
                leaf_digest,
                candidate,
            )
            .await
            .map_err(|_| AuthError::DatabaseError("Certificate binding lookup failed".to_owned()))?
        {
            return Err(AuthError::Unauthorized);
        }
    } else {
        return Err(AuthError::DatabaseError(
            "Database required for certificate-bound service token validation".to_owned(),
        ));
    }
    Ok(claims)
}

/// Rejects impossible persisted scope combinations before they become JWT claims.
///
/// The database CHECK is the authoritative guard, but this explicit boundary
/// keeps a corrupted or partially migrated record from silently minting a
/// token with a misleading organization context.
pub(crate) fn service_scope_is_well_formed(scope: &svc_db::ServiceClientScope) -> bool {
    matches!(
        (scope.scope_kind.as_str(), scope.organization_id.as_deref()),
        (svc_db::SERVICE_CLIENT_SCOPE_PLATFORM, None)
            | (svc_db::SERVICE_CLIENT_SCOPE_ORGANIZATION, Some(_))
    )
}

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
    mint_service_token_with_binding(
        state,
        ServiceTokenMintInput {
            service_id,
            principal_id,
            organization_id,
            scopes,
            audience,
            expires_in,
            certificate_thumbprint: None,
        },
    )
}

pub(crate) struct ServiceTokenMintInput<'a> {
    pub(crate) service_id: &'a str,
    pub(crate) principal_id: Option<&'a str>,
    pub(crate) organization_id: Option<&'a str>,
    pub(crate) scopes: &'a [String],
    pub(crate) audience: &'a str,
    pub(crate) expires_in: i64,
    pub(crate) certificate_thumbprint: Option<&'a str>,
}

/// Sign one service JWT with an optional RFC 8705 certificate confirmation.
pub(crate) fn mint_service_token_with_binding(
    state: &AppState,
    input: ServiceTokenMintInput<'_>,
) -> Result<String, AuthError> {
    let now = Utc::now().timestamp();
    let exp = now + input.expires_in;

    let claims = ServiceClaims {
        sub: format!("service:{}", input.service_id),
        principal_id: input.principal_id.map(str::to_string),
        principal_type: Some("service".to_string()),
        organization_id: input.organization_id.map(str::to_string),
        cnf: input
            .certificate_thumbprint
            .map(|thumbprint| CertificateConfirmation {
                x5t_s256: thumbprint.to_owned(),
            }),
        iss: state.config.jwt_issuer.clone(),
        aud: input.audience.to_string(),
        scope: input.scopes.to_vec(),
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
pub(crate) fn resolve_scopes(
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
pub(crate) fn resolve_audience(
    requested: &Option<String>,
    allowed: &[String],
) -> Result<String, AuthError> {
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

pub(crate) async fn audit_service_event(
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

    #[test]
    fn public_service_tokens_omit_certificate_confirmation() {
        let state = AppState::new(crate::config::Config::default(), None)
            .expect("default state must build");
        let token = mint_service_token(
            &state,
            "orders",
            None,
            None,
            &["read".to_owned()],
            "orders-api",
            60,
        )
        .expect("public service token must sign");
        let claims = decode_service_token(&state, &token).expect("token must decode");
        assert!(claims.cnf.is_none());
    }

    #[test]
    fn machine_service_tokens_include_verified_certificate_confirmation() {
        let state = AppState::new(crate::config::Config::default(), None)
            .expect("default state must build");
        let thumbprint = CertificateThumbprint::from_leaf_der(b"verified-leaf")
            .expect("leaf digest must produce thumbprint");
        let scopes = ["machine.service_token.read".to_owned()];
        let token = mint_service_token_with_binding(
            &state,
            ServiceTokenMintInput {
                service_id: "orders",
                principal_id: None,
                organization_id: None,
                scopes: &scopes,
                audience: "keylo-machine-resource",
                expires_in: 60,
                certificate_thumbprint: Some(thumbprint.as_str()),
            },
        )
        .expect("bound service token must sign");
        let claims = decode_service_token(&state, &token).expect("token must decode");
        assert_eq!(
            claims
                .cnf
                .as_ref()
                .map(|confirmation| confirmation.x5t_s256.as_str()),
            Some(thumbprint.as_str())
        );
    }
}
