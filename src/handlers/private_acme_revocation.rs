use super::{
    private_acme_order_auth::validate_account_jws_request,
    private_acme_support::{problem, set_acme_headers},
};
use crate::{
    db,
    db::private_acme::PrivateAcmeCertificateRevocationOutcome,
    private_acme::{PrivateAcmeServiceConfig, PRIVATE_ACME_REVOKE_CERT_PATH},
    state::AppState,
};
use axum::{
    body::Body,
    extract::{Extension, Request, State},
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer;

const PROBLEM_ALREADY_REVOKED: &str = "urn:ietf:params:acme:error:alreadyRevoked";
const PROBLEM_BAD_REVOCATION_REASON: &str = "urn:ietf:params:acme:error:badRevocationReason";
const PROBLEM_UNAUTHORIZED: &str = "urn:ietf:params:acme:error:unauthorized";
const PROBLEM_MALFORMED: &str = "urn:ietf:params:acme:error:malformed";
const PROBLEM_SERVER_INTERNAL: &str = "urn:ietf:params:acme:error:serverInternal";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeCertPayload {
    certificate: String,
}

pub async fn revoke_certificate(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request<Body>,
) -> Response {
    let Some(crl_signer) = configured_crl_signer(&config) else {
        return disabled_route_problem(&state, &config).await;
    };
    let verified = match validate_account_jws_request(
        &state,
        &config,
        request,
        PRIVATE_ACME_REVOKE_CERT_PATH,
        &config.revoke_cert_url(),
    )
    .await
    {
        Ok(verified) => verified,
        Err(response) => return *response,
    };
    if !super::private_acme::consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return super::private_acme_support::bad_nonce(&state, &config).await;
    }
    let certificate = match validate_payload(&verified.payload) {
        Ok(certificate) => certificate,
        Err(error) => return payload_problem(&state, &config, error).await,
    };
    let Some(pool) = state.db.as_deref() else {
        return database_problem(&state, &config).await;
    };
    let outcome = db::private_acme::revoke_private_acme_certificate_with_crl_signer(
        pool,
        crate::models::RecordPrivateAcmeCertificateRevocationParams {
            trust_domain_id: config.trust_domain_id(),
            account_id: &verified.account_id,
            certificate_sha256: &certificate.sha256,
            serial_number: &certificate.serial_number,
            reason: "unspecified",
        },
        crl_signer.client(),
    )
    .await;
    render_outcome(
        &state,
        &config,
        &verified.account_id,
        &certificate.sha256,
        outcome,
    )
    .await
}

fn configured_crl_signer(
    config: &PrivateAcmeServiceConfig,
) -> Option<&crate::private_acme::PrivateAcmeCrlSignerConfig> {
    config.issuance()?.crl_signer()
}

async fn disabled_route_problem(state: &AppState, config: &PrivateAcmeServiceConfig) -> Response {
    acme_problem(
        state,
        config,
        StatusCode::NOT_FOUND,
        PROBLEM_UNAUTHORIZED,
        "The private ACME revocation route is not enabled.",
        false,
    )
    .await
}

fn validate_payload(payload: &[u8]) -> Result<CertificateIdentity, PayloadValidationError> {
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| PayloadValidationError::Malformed)?;
    if value
        .as_object()
        .is_some_and(|object| object.contains_key("reason"))
    {
        return Err(PayloadValidationError::BadRevocationReason);
    }
    let payload: RevokeCertPayload =
        serde_json::from_value(value).map_err(|_| PayloadValidationError::Malformed)?;
    decode_certificate(&payload.certificate).ok_or(PayloadValidationError::Malformed)
}

#[derive(Clone, Copy)]
enum PayloadValidationError {
    Malformed,
    BadRevocationReason,
}

async fn payload_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    error: PayloadValidationError,
) -> Response {
    let (problem_type, detail) = match error {
        PayloadValidationError::Malformed => (
            PROBLEM_MALFORMED,
            "The certificate field must be one canonical base64url DER certificate.",
        ),
        PayloadValidationError::BadRevocationReason => (
            PROBLEM_BAD_REVOCATION_REASON,
            "The Keylo private ACME profile currently accepts only omitted revocation reasons.",
        ),
    };
    acme_problem(
        state,
        config,
        StatusCode::BAD_REQUEST,
        problem_type,
        detail,
        true,
    )
    .await
}

async fn render_outcome(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    account_id: &str,
    certificate_sha256: &str,
    outcome: anyhow::Result<PrivateAcmeCertificateRevocationOutcome>,
) -> Response {
    match outcome {
        Ok(PrivateAcmeCertificateRevocationOutcome::Created { replay_nonce }) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::OK;
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            set_acme_headers(&mut response, config, Some(&replay_nonce));
            tracing::info!(
                trust_domain_id = %config.trust_domain_id(),
                account_id = %account_id,
                certificate_sha256 = %certificate_sha256,
                "Private ACME certificate revocation committed with a verified CRL snapshot."
            );
            response
        }
        Ok(PrivateAcmeCertificateRevocationOutcome::AlreadyRevoked) => {
            acme_problem(
                state,
                config,
                StatusCode::BAD_REQUEST,
                PROBLEM_ALREADY_REVOKED,
                "The certificate has already been revoked.",
                true,
            )
            .await
        }
        Ok(PrivateAcmeCertificateRevocationOutcome::CertificateNotFound) => {
            acme_problem(
                state,
                config,
                StatusCode::FORBIDDEN,
                PROBLEM_UNAUTHORIZED,
                "This account is not authorized to revoke the certificate.",
                true,
            )
            .await
        }
        Err(_) => {
            tracing::warn!(
                trust_domain_id = %config.trust_domain_id(),
                account_id = %account_id,
                "Private ACME revocation transaction or CRL signer validation failed."
            );
            database_problem(state, config).await
        }
    }
}

struct CertificateIdentity {
    sha256: String,
    serial_number: String,
}

fn decode_certificate(encoded: &str) -> Option<CertificateIdentity> {
    if encoded.is_empty() || encoded.len() > 90 * 1024 {
        return None;
    }
    let der = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    if der.is_empty() || der.len() > 64 * 1024 || URL_SAFE_NO_PAD.encode(&der) != encoded {
        return None;
    }
    let (remaining, certificate) =
        x509_parser::certificate::X509Certificate::from_der(&der).ok()?;
    if !remaining.is_empty() {
        return None;
    }
    Some(CertificateIdentity {
        sha256: hex::encode(Sha256::digest(&der)),
        serial_number: certificate.tbs_certificate.raw_serial_as_string(),
    })
}

async fn database_problem(state: &AppState, config: &PrivateAcmeServiceConfig) -> Response {
    acme_problem(
        state,
        config,
        StatusCode::SERVICE_UNAVAILABLE,
        PROBLEM_SERVER_INTERNAL,
        "The private ACME revocation transaction or CRL signer is unavailable.",
        true,
    )
    .await
}

async fn acme_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    status: StatusCode,
    problem_type: &'static str,
    detail: &'static str,
    include_nonce: bool,
) -> Response {
    problem(
        Some(state),
        config,
        status,
        problem_type,
        detail,
        include_nonce,
    )
    .await
}
