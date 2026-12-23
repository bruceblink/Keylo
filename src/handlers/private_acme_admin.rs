//! Human-admin configuration for account-scoped private ACME DNS grants.

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, NaiveDateTime};
use serde::Deserialize;

use crate::{
    db,
    errors::AuthError,
    models::{Claims, CreatePrivateAcmeDnsGrantParams, PrivateAcmeDnsGrant},
    private_acme::PrivateAcmeServiceConfig,
    state::AppState,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePrivateAcmeDnsGrantRequest {
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub dns_name: String,
    pub approval_reference: String,
    pub expires_at: String,
}

/// Create one exact DNS grant through the already configured ACME trust domain.
pub async fn create_dns_grant(
    claims: Claims,
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Path(trust_domain_id): Path<String>,
    Json(payload): Json<CreatePrivateAcmeDnsGrantRequest>,
) -> Result<(StatusCode, Json<PrivateAcmeDnsGrant>), AuthError> {
    require_configured_domain(&config, &trust_domain_id)?;
    let expires_at = parse_expiration(&payload.expires_at)?;
    let (grant, created) = db::create_private_acme_dns_grant_with_audit(
        require_db(&state)?,
        CreatePrivateAcmeDnsGrantParams {
            trust_domain_id: &trust_domain_id,
            account_id: &payload.account_id,
            profile_id: &payload.profile_id,
            profile_version: payload.profile_version,
            issuer_provider_id: &payload.issuer_provider_id,
            dns_name: &payload.dns_name,
            approval_reference: &payload.approval_reference,
            approved_by: &claims.sub,
            expires_at,
        },
        &claims.sub,
    )
    .await
    .map_err(map_grant_error)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(grant)))
}

/// Read one grant only through the configured active trust domain.
pub async fn get_dns_grant(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Path((trust_domain_id, grant_id)): Path<(String, String)>,
) -> Result<Json<PrivateAcmeDnsGrant>, AuthError> {
    require_configured_domain(&config, &trust_domain_id)?;
    db::get_private_acme_dns_grant(require_db(&state)?, &trust_domain_id, &grant_id)
        .await
        .map_err(map_grant_error)?
        .map(Json)
        .ok_or(AuthError::NotFound)
}

fn require_configured_domain(
    config: &PrivateAcmeServiceConfig,
    trust_domain_id: &str,
) -> Result<(), AuthError> {
    if config.trust_domain_id() == trust_domain_id {
        Ok(())
    } else {
        Err(AuthError::NotFound)
    }
}

fn parse_expiration(value: &str) -> Result<NaiveDateTime, AuthError> {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.naive_utc())
        .map_err(|_| AuthError::InvalidRequest("private_acme_dns_grant_expiry_invalid".to_owned()))
}

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Private ACME state is unavailable".to_owned()))
}

fn map_grant_error(error: anyhow::Error) -> AuthError {
    let code = error.to_string();
    match code.as_str() {
        "private_acme_trust_domain_not_active"
        | "private_acme_trust_domain_id_invalid"
        | "private_acme_account_not_active"
        | "private_acme_account_id_invalid"
        | "private_acme_account_scope_mismatch"
        | "private_acme_dns_grant_not_found" => AuthError::NotFound,
        "private_acme_dns_grant_approval_mismatch" | "private_acme_dns_grant_approval_conflict" => {
            AuthError::Conflict(code)
        }
        "private_acme_dns_name_not_canonical"
        | "private_acme_profile_version_invalid"
        | "private_acme_profile_id_invalid"
        | "private_acme_issuer_provider_id_invalid"
        | "private_acme_approval_reference_invalid"
        | "private_acme_approved_by_invalid"
        | "private_acme_dns_grant_expired"
        | "private_acme_server_profile_not_active"
        | "private_acme_profile_scope_or_version_mismatch"
        | "private_acme_issuer_not_available"
        | "private_acme_issuer_scope_mismatch" => AuthError::InvalidRequest(code),
        _ => AuthError::DatabaseError("Private ACME DNS authorization failed".to_owned()),
    }
}
