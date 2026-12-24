use axum::extract::{Path, State};
use axum::Json;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, NaiveDateTime, Utc};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde::Deserialize;
use serde_json::json;
use x509_parser::prelude::ASN1Time;

use crate::db::private_ca as private_ca_db;
use crate::errors::{is_unique_violation, AuthError};
use crate::models::{
    CertificateRevocationListSnapshot, Claims, CreateCertificateOrderParams,
    CreateCertificateProfileParams, CreateEnrollmentParams, CreateTrustDomainParams,
    RecordCertificateParams, RegisterIssuerProviderParams, RevokeCertificateParams,
};
use crate::private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_issued_metadata_at;
use crate::private_ca_certificate_http::verified_certificate_pem_response;
use crate::private_ca_certificate_pem::encode_verified_certificate_artifact_pem;
use crate::private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer;
use crate::private_ca_crl_freshness::default_crl_freshness_policy;
use crate::private_ca_crl_http::fresh_verified_crl_pem_response;
use crate::state::AppState;

const MAX_CERTIFICATE_CHAIN_PEM_BYTES: usize = 128 * 1024;
const MAX_CRL_DER_BYTES: usize = 256 * 1024;
const MAX_CRL_DER_BASE64_BYTES: usize = MAX_CRL_DER_BYTES.div_ceil(3) * 4;

#[derive(Debug, Deserialize)]
pub struct CreateTrustDomainRequest {
    pub organization_id: Option<String>,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateCertificateProfileRequest {
    pub trust_domain_id: String,
    pub name: String,
    pub version: i64,
    pub profile_type: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterIssuerProviderRequest {
    pub trust_domain_id: String,
    pub name: String,
    pub provider_type: String,
    pub endpoint: Option<String>,
    pub trusted_root_sha256: Option<String>,
    pub issuing_ca_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateEnrollmentRequest {
    pub trust_domain_id: String,
    pub profile_id: String,
    pub issuer_provider_id: Option<String>,
    pub subject: String,
    pub idempotency_key: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateCertificateOrderRequest {
    pub enrollment_id: String,
    pub request_digest: String,
    pub idempotency_key: String,
}

#[derive(Debug, Deserialize)]
pub struct RecordIssuedCertificateRequest {
    pub order_id: String,
    pub serial_number: String,
    pub certificate_sha256: String,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeCertificateRequest {
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct DeliverCertificateRequest {
    pub certificate_chain_pem: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverCrlRequest {
    pub crl_der_base64: String,
    pub issuer_certificate_der_base64: String,
}

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn map_private_ca_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    if is_unique_violation(error.as_ref()) {
        return AuthError::Conflict("Private CA metadata already exists".to_string());
    }
    if message.starts_with("private_ca_") {
        return match message.as_str() {
            "private_ca_trust_domain_not_active"
            | "private_ca_organization_not_active"
            | "private_ca_profile_not_active"
            | "private_ca_enrollment_not_eligible"
            | "private_ca_order_not_issuable" => AuthError::InvalidRequest(message),
            _ if message.contains("idempotency_mismatch") => AuthError::Conflict(message),
            _ => AuthError::InvalidRequest(message),
        };
    }
    AuthError::DatabaseError(message)
}

fn map_private_ca_crl_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    match message.as_str() {
        // Unknown and disabled trust domains have the same database result.
        // Treat both as a missing resource so the endpoint does not disclose
        // whether a disabled domain ever existed.
        "private_ca_trust_domain_not_active" => AuthError::NotFound,
        "private_ca_trust_domain_id_invalid" => AuthError::InvalidRequest(message),
        _ => map_private_ca_error(error),
    }
}

async fn audit(state: &AppState, event: &str, actor: &str, detail: &str) {
    if let Some(db) = state.db.as_deref() {
        if let Err(error) =
            crate::db::create_audit_log_in_global_scope(db, event, Some(actor), Some(detail)).await
        {
            tracing::warn!(event, error = %error, "private CA audit write failed");
        }
    }
}

fn parse_timestamp(value: &str, field: &str) -> Result<NaiveDateTime, AuthError> {
    if let Ok(date) = DateTime::parse_from_rfc3339(value) {
        return Ok(date.naive_utc());
    }
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
        .map_err(|_| AuthError::InvalidRequest(format!("{field} must be RFC3339")))
}

pub async fn create_trust_domain(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateTrustDomainRequest>,
) -> Result<Json<crate::models::TrustDomain>, AuthError> {
    let db = require_db(&state)?;
    let row = private_ca_db::create_trust_domain(
        db,
        CreateTrustDomainParams {
            organization_id: payload.organization_id.as_deref(),
            name: &payload.name,
        },
    )
    .await
    .map_err(map_private_ca_error)?;
    audit(
        &state,
        "private_ca.trust_domain.created",
        &claims.sub,
        &row.id,
    )
    .await;
    Ok(Json(row))
}

pub async fn get_trust_domain(
    State(state): State<AppState>,
    Path(trust_domain_id): Path<String>,
) -> Result<Json<crate::models::TrustDomain>, AuthError> {
    let row = private_ca_db::get_trust_domain(require_db(&state)?, &trust_domain_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(row))
}

/// Return only the revocation metadata for one active trust domain.
///
/// The database query selects trust-domain scope, revocation identifiers,
/// serials, certificate digests, timestamps and reasons. It never reads or
/// returns DER, PEM, CSR or private-key material.
pub async fn get_certificate_revocation_list_snapshot(
    State(state): State<AppState>,
    Path(trust_domain_id): Path<String>,
) -> Result<Json<CertificateRevocationListSnapshot>, AuthError> {
    let snapshot =
        crate::db::list_certificate_revocation_list_snapshot(require_db(&state)?, &trust_domain_id)
            .await
            .map_err(map_private_ca_crl_error)?;
    Ok(Json(snapshot))
}

/// Verify and return a caller-supplied public CRL for one active trust domain.
///
/// The database remains metadata-only. The request carries a bounded DER CRL
/// and its public issuer certificate; both are decoded, bound to the current
/// revocation snapshot, and signature-checked before PEM formatting. No DER,
/// PEM, CSR, or key material is persisted by this handler.
pub async fn deliver_certificate_revocation_list(
    State(state): State<AppState>,
    Path(trust_domain_id): Path<String>,
    Json(payload): Json<DeliverCrlRequest>,
) -> Result<axum::response::Response, AuthError> {
    let crl_der = decode_public_der(&payload.crl_der_base64, "crl_der_base64")?;
    let issuer_der = decode_public_der(
        &payload.issuer_certificate_der_base64,
        "issuer_certificate_der_base64",
    )?;
    let snapshot =
        crate::db::list_certificate_revocation_list_snapshot(require_db(&state)?, &trust_domain_id)
            .await
            .map_err(map_private_ca_crl_error)?;
    let artifact = verify_private_ca_crl_artifact_with_issuer(&crl_der, &issuer_der, &snapshot)
        .map_err(|error| AuthError::InvalidRequest(error.to_string()))?;
    fresh_verified_crl_pem_response(
        &artifact,
        Utc::now().timestamp(),
        default_crl_freshness_policy(),
    )
    .map_err(|error| AuthError::InvalidRequest(error.to_string()))
}

pub async fn disable_trust_domain(
    claims: Claims,
    State(state): State<AppState>,
    Path(trust_domain_id): Path<String>,
) -> Result<Json<crate::models::TrustDomain>, AuthError> {
    let row = private_ca_db::disable_trust_domain(require_db(&state)?, &trust_domain_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    audit(
        &state,
        "private_ca.trust_domain.disabled",
        &claims.sub,
        &row.id,
    )
    .await;
    Ok(Json(row))
}

pub async fn create_certificate_profile(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateCertificateProfileRequest>,
) -> Result<Json<crate::models::CertificateProfile>, AuthError> {
    let row = private_ca_db::create_certificate_profile(
        require_db(&state)?,
        CreateCertificateProfileParams {
            trust_domain_id: &payload.trust_domain_id,
            name: &payload.name,
            version: payload.version,
            profile_type: &payload.profile_type,
        },
    )
    .await
    .map_err(map_private_ca_error)?;
    audit(&state, "private_ca.profile.created", &claims.sub, &row.id).await;
    Ok(Json(row))
}

pub async fn get_certificate_profile(
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
) -> Result<Json<crate::models::CertificateProfile>, AuthError> {
    let row = private_ca_db::get_certificate_profile(require_db(&state)?, &profile_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(row))
}

pub async fn activate_certificate_profile(
    claims: Claims,
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
) -> Result<Json<crate::models::CertificateProfile>, AuthError> {
    let row = private_ca_db::activate_certificate_profile(require_db(&state)?, &profile_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    audit(&state, "private_ca.profile.activated", &claims.sub, &row.id).await;
    Ok(Json(row))
}

pub async fn register_issuer_provider(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<RegisterIssuerProviderRequest>,
) -> Result<Json<crate::models::IssuerProvider>, AuthError> {
    let row = private_ca_db::register_issuer_provider_with_ca_pins(
        require_db(&state)?,
        RegisterIssuerProviderParams {
            trust_domain_id: &payload.trust_domain_id,
            name: &payload.name,
            provider_type: &payload.provider_type,
            endpoint: payload.endpoint.as_deref(),
        },
        payload.trusted_root_sha256.as_deref(),
        payload.issuing_ca_sha256.as_deref(),
    )
    .await
    .map_err(map_private_ca_error)?;
    audit(
        &state,
        "private_ca.issuer_provider.registered",
        &claims.sub,
        &row.id,
    )
    .await;
    Ok(Json(row))
}

pub async fn get_issuer_provider(
    State(state): State<AppState>,
    Path(issuer_id): Path<String>,
) -> Result<Json<crate::models::IssuerProvider>, AuthError> {
    let row = private_ca_db::get_issuer_provider(require_db(&state)?, &issuer_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(row))
}

pub async fn create_enrollment(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateEnrollmentRequest>,
) -> Result<Json<crate::models::CertificateEnrollment>, AuthError> {
    let row = private_ca_db::create_enrollment(
        require_db(&state)?,
        CreateEnrollmentParams {
            trust_domain_id: &payload.trust_domain_id,
            profile_id: &payload.profile_id,
            issuer_provider_id: payload.issuer_provider_id.as_deref(),
            subject: &payload.subject,
            idempotency_key: &payload.idempotency_key,
        },
    )
    .await
    .map_err(map_private_ca_error)?;
    audit(
        &state,
        "private_ca.enrollment.created",
        &claims.sub,
        &row.id,
    )
    .await;
    Ok(Json(row))
}

pub async fn get_enrollment(
    State(state): State<AppState>,
    Path(enrollment_id): Path<String>,
) -> Result<Json<crate::models::CertificateEnrollment>, AuthError> {
    let row = private_ca_db::get_enrollment(require_db(&state)?, &enrollment_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(row))
}

pub async fn create_certificate_order(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<CreateCertificateOrderRequest>,
) -> Result<Json<crate::models::CertificateOrder>, AuthError> {
    let row = private_ca_db::create_certificate_order(
        require_db(&state)?,
        CreateCertificateOrderParams {
            enrollment_id: &payload.enrollment_id,
            request_digest: &payload.request_digest,
            idempotency_key: &payload.idempotency_key,
        },
    )
    .await
    .map_err(map_private_ca_error)?;
    audit(&state, "private_ca.order.created", &claims.sub, &row.id).await;
    Ok(Json(row))
}

pub async fn get_certificate_order(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
) -> Result<Json<crate::models::CertificateOrder>, AuthError> {
    let row = private_ca_db::get_certificate_order(require_db(&state)?, &order_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(row))
}

pub async fn record_issued_certificate(
    claims: Claims,
    State(state): State<AppState>,
    Json(payload): Json<RecordIssuedCertificateRequest>,
) -> Result<Json<crate::models::IssuedCertificate>, AuthError> {
    let not_before = parse_timestamp(&payload.not_before, "not_before")?;
    let not_after = parse_timestamp(&payload.not_after, "not_after")?;
    let row = private_ca_db::record_issued_certificate(
        require_db(&state)?,
        RecordCertificateParams {
            order_id: &payload.order_id,
            serial_number: &payload.serial_number,
            certificate_sha256: &payload.certificate_sha256,
            subject: &payload.subject,
            not_before,
            not_after,
        },
    )
    .await
    .map_err(map_private_ca_error)?;
    audit(
        &state,
        "private_ca.certificate.recorded",
        &claims.sub,
        &row.id,
    )
    .await;
    Ok(Json(row))
}

pub async fn get_issued_certificate(
    State(state): State<AppState>,
    Path(certificate_id): Path<String>,
) -> Result<Json<crate::models::IssuedCertificate>, AuthError> {
    let row = private_ca_db::get_issued_certificate(require_db(&state)?, &certificate_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    Ok(Json(row))
}

pub async fn deliver_certificate(
    State(state): State<AppState>,
    Path(certificate_id): Path<String>,
    Json(payload): Json<DeliverCertificateRequest>,
) -> Result<axum::response::Response, AuthError> {
    let certificate = private_ca_db::get_issued_certificate(require_db(&state)?, &certificate_id)
        .await
        .map_err(map_private_ca_error)?
        .ok_or(AuthError::NotFound)?;
    if certificate.status != "issued" {
        return Err(AuthError::InvalidRequest(
            "private_ca_certificate_not_issued".to_owned(),
        ));
    }
    let chain = parse_certificate_chain_pem(&payload.certificate_chain_pem)?;
    let chain_refs = chain.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let artifact = verify_certificate_delivery_artifact_for_issued_metadata_at(
        &chain_refs,
        &certificate.certificate_sha256,
        &certificate.subject,
        &certificate.serial_number,
        certificate.not_before,
        certificate.not_after,
        ASN1Time::now(),
    )
    .map_err(|error| AuthError::InvalidRequest(error.to_string()))?;
    let pem = encode_verified_certificate_artifact_pem(&artifact)
        .map_err(|error| AuthError::InvalidRequest(error.to_string()))?;
    Ok(verified_certificate_pem_response(&pem))
}

pub async fn revoke_certificate(
    claims: Claims,
    State(state): State<AppState>,
    Path(certificate_id): Path<String>,
    Json(payload): Json<RevokeCertificateRequest>,
) -> Result<Json<crate::models::CertificateRevocation>, AuthError> {
    let row = private_ca_db::revoke_certificate(
        require_db(&state)?,
        RevokeCertificateParams {
            certificate_id: &certificate_id,
            reason: &payload.reason,
        },
    )
    .await
    .map_err(map_private_ca_error)?
    .ok_or(AuthError::NotFound)?;
    audit(
        &state,
        "private_ca.certificate.revoked",
        &claims.sub,
        &json!({"certificate_id": row.certificate_id, "revocation_id": row.id}).to_string(),
    )
    .await;
    Ok(Json(row))
}

fn parse_certificate_chain_pem(value: &str) -> Result<Vec<Vec<u8>>, AuthError> {
    if value.len() > MAX_CERTIFICATE_CHAIN_PEM_BYTES {
        return Err(AuthError::InvalidRequest(
            "private_ca_certificate_chain_too_large".to_owned(),
        ));
    }
    if value.contains("PRIVATE KEY") || value.contains("CERTIFICATE REQUEST") {
        return Err(AuthError::InvalidRequest(
            "private_ca_certificate_chain_contains_sensitive_pem".to_owned(),
        ));
    }
    let certificates = CertificateDer::pem_slice_iter(value.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            AuthError::InvalidRequest("private_ca_certificate_chain_pem_invalid".to_owned())
        })?;
    if certificates.is_empty() {
        return Err(AuthError::InvalidRequest(
            "private_ca_certificate_chain_empty".to_owned(),
        ));
    }
    Ok(certificates
        .into_iter()
        .map(|certificate| certificate.as_ref().to_vec())
        .collect())
}

fn decode_public_der(value: &str, field: &str) -> Result<Vec<u8>, AuthError> {
    if value.is_empty() || value.len() > MAX_CRL_DER_BASE64_BYTES {
        return Err(AuthError::InvalidRequest(format!(
            "private_ca_crl_{field}_too_large"
        )));
    }
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| AuthError::InvalidRequest(format!("private_ca_crl_{field}_base64_invalid")))?;
    if decoded.is_empty() || decoded.len() > MAX_CRL_DER_BYTES {
        return Err(AuthError::InvalidRequest(format!(
            "private_ca_crl_{field}_too_large"
        )));
    }
    Ok(decoded)
}
