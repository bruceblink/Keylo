use super::{
    private_acme_auth::{read_jws_body, request_target_is_secure, trust_domain_is_active},
    private_acme_order_auth::validate_parsed_account_jws_request,
    private_acme_support::{problem, set_acme_headers},
};
use crate::{
    db,
    db::private_acme::PrivateAcmeCertificateRevocationOutcome,
    private_acme::{
        jws::{
            parse_acme_revoke_cert_jws, verify_acme_jws_payload,
            verify_certificate_jwk_matches_spki, AcmeJwsKey,
        },
        PrivateAcmeServiceConfig, PRIVATE_ACME_REVOKE_CERT_PATH,
    },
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
const PROBLEM_BAD_ALGORITHM: &str = "urn:ietf:params:acme:error:badSignatureAlgorithm";
const PROBLEM_BAD_PUBLIC_KEY: &str = "urn:ietf:params:acme:error:badPublicKey";
const PROBLEM_BAD_SIGNATURE: &str = "urn:ietf:params:acme:error:badSignature";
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
    let authorized = match authorize_revocation_request(&state, &config, request).await {
        Ok(authorized) => authorized,
        Err(response) => return *response,
    };
    let Some(pool) = state.db.as_deref() else {
        return database_problem(&state, &config).await;
    };
    let outcome = db::private_acme::revoke_private_acme_certificate_with_crl_signer(
        pool,
        crate::models::RecordPrivateAcmeCertificateRevocationParams {
            trust_domain_id: config.trust_domain_id(),
            account_id: &authorized.account_id,
            certificate_sha256: &authorized.certificate.sha256,
            serial_number: &authorized.certificate.serial_number,
            reason: "unspecified",
        },
        authorized.actor,
        crl_signer.client(),
    )
    .await;
    render_outcome(
        &state,
        &config,
        &authorized.requester,
        &authorized.certificate.sha256,
        outcome,
    )
    .await
}

struct AuthorizedRevocation {
    account_id: String,
    certificate: CertificateIdentity,
    actor: db::private_acme::PrivateAcmeCertificateRevocationActor,
    requester: String,
}

async fn authorize_revocation_request(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    request: Request<Body>,
) -> Result<AuthorizedRevocation, Box<Response>> {
    let parsed = parse_revocation_request(state, config, request).await?;
    match parsed.key.clone() {
        AcmeJwsKey::Kid(_) => authorize_account_revocation(state, config, parsed).await,
        AcmeJwsKey::Jwk(jwk) => {
            authorize_certificate_key_revocation(state, config, parsed, jwk).await
        }
    }
}

async fn parse_revocation_request(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    request: Request<Body>,
) -> Result<crate::private_acme::jws::ParsedAcmeJws, Box<Response>> {
    if !request_target_is_secure(&request, config, PRIVATE_ACME_REVOKE_CERT_PATH) {
        drop(request);
        return Err(Box::new(
            acme_problem(
                state,
                config,
                StatusCode::UNAUTHORIZED,
                PROBLEM_UNAUTHORIZED,
                "The request did not use the configured HTTPS endpoint.",
                false,
            )
            .await,
        ));
    }
    if !trust_domain_is_active(state, config).await {
        return Err(Box::new(
            acme_problem(
                state,
                config,
                StatusCode::UNAUTHORIZED,
                PROBLEM_UNAUTHORIZED,
                "The configured trust domain is not active.",
                false,
            )
            .await,
        ));
    }
    let body = read_jws_body(request).await?;
    let parsed = match parse_acme_revoke_cert_jws(&body) {
        Ok(parsed) => parsed,
        Err(error) => return Err(Box::new(revoke_jws_problem(state, config, error).await)),
    };
    if parsed.url != config.revoke_cert_url() {
        return Err(Box::new(
            acme_problem(
                state,
                config,
                StatusCode::UNAUTHORIZED,
                PROBLEM_UNAUTHORIZED,
                "The protected URL did not match the configured ACME endpoint.",
                true,
            )
            .await,
        ));
    }
    Ok(parsed)
}

async fn authorize_account_revocation(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    parsed: crate::private_acme::jws::ParsedAcmeJws,
) -> Result<AuthorizedRevocation, Box<Response>> {
    let verified =
        validate_parsed_account_jws_request(state, config, parsed, &config.revoke_cert_url())
            .await?;
    if !super::private_acme::consume_nonce(state, config, &verified.parsed.nonce).await {
        return Err(Box::new(
            super::private_acme_support::bad_nonce(state, config).await,
        ));
    }
    let certificate = match validate_payload(&verified.payload) {
        Ok(certificate) => certificate,
        Err(error) => return Err(Box::new(payload_problem(state, config, error).await)),
    };
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(database_problem(state, config).await));
    };
    let owner_account_id = match db::private_acme::find_private_acme_certificate_owner(
        pool,
        config.trust_domain_id(),
        &certificate.sha256,
        &certificate.serial_number,
    )
    .await
    {
        Ok(Some(owner)) => owner,
        Ok(None) => return Err(Box::new(unauthorized_certificate(state, config).await)),
        Err(_) => return Err(Box::new(database_problem(state, config).await)),
    };
    let actor = db::private_acme::PrivateAcmeCertificateRevocationActor::Account(
        verified.account_id.clone(),
    );
    Ok(AuthorizedRevocation {
        requester: format!("private_acme.account:{}", verified.account_id),
        account_id: owner_account_id,
        certificate,
        actor,
    })
}

async fn authorize_certificate_key_revocation(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    parsed: crate::private_acme::jws::ParsedAcmeJws,
    jwk: Box<jsonwebtoken::jwk::Jwk>,
) -> Result<AuthorizedRevocation, Box<Response>> {
    let payload = match verify_acme_jws_payload(&parsed, &jwk) {
        Ok(payload) => payload,
        Err(error) => return Err(Box::new(revoke_jws_problem(state, config, error).await)),
    };
    let certificate = match validate_payload(&payload) {
        Ok(certificate) => certificate,
        Err(error) => return Err(Box::new(payload_problem(state, config, error).await)),
    };
    if !certificate_jwk_matches(&jwk, &certificate.der) {
        return Err(Box::new(
            acme_problem(
                state,
                config,
                StatusCode::FORBIDDEN,
                PROBLEM_UNAUTHORIZED,
                "The JWK does not match the target certificate public key.",
                true,
            )
            .await,
        ));
    }
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(database_problem(state, config).await));
    };
    let account_id = match db::private_acme::find_private_acme_certificate_owner(
        pool,
        config.trust_domain_id(),
        &certificate.sha256,
        &certificate.serial_number,
    )
    .await
    {
        Ok(Some(owner)) => owner,
        Ok(None) => return Err(Box::new(unauthorized_certificate(state, config).await)),
        Err(_) => return Err(Box::new(database_problem(state, config).await)),
    };
    if !super::private_acme::consume_nonce(state, config, &parsed.nonce).await {
        return Err(Box::new(
            super::private_acme_support::bad_nonce(state, config).await,
        ));
    }
    let actor = db::private_acme::PrivateAcmeCertificateRevocationActor::CertificateKey(
        certificate.sha256.clone(),
    );
    Ok(AuthorizedRevocation {
        requester: format!("private_acme.certificate_key:{}", certificate.sha256),
        account_id,
        certificate,
        actor,
    })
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

async fn revoke_jws_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    error: crate::private_acme::jws::AcmeJwsError,
) -> Response {
    let (status, problem_type, detail) = match error {
        crate::private_acme::jws::AcmeJwsError::Malformed => (
            StatusCode::BAD_REQUEST,
            PROBLEM_MALFORMED,
            "The request is not a supported Flattened JWS object.",
        ),
        crate::private_acme::jws::AcmeJwsError::BadAlgorithm => (
            StatusCode::BAD_REQUEST,
            PROBLEM_BAD_ALGORITHM,
            "The revokeCert request algorithm is not supported for its public key type.",
        ),
        crate::private_acme::jws::AcmeJwsError::BadPublicKey => (
            StatusCode::BAD_REQUEST,
            PROBLEM_BAD_PUBLIC_KEY,
            "The revokeCert request JWK is not a supported public signing key.",
        ),
        crate::private_acme::jws::AcmeJwsError::BadSignature => (
            StatusCode::UNAUTHORIZED,
            PROBLEM_BAD_SIGNATURE,
            "The JWS signature did not verify.",
        ),
    };
    acme_problem(state, config, status, problem_type, detail, true).await
}

async fn unauthorized_certificate(state: &AppState, config: &PrivateAcmeServiceConfig) -> Response {
    acme_problem(
        state,
        config,
        StatusCode::FORBIDDEN,
        PROBLEM_UNAUTHORIZED,
        "This request is not authorized to revoke the certificate.",
        true,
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
    requester: &str,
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
                requester = %requester,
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
                requester = %requester,
                "Private ACME revocation transaction or CRL signer validation failed."
            );
            database_problem(state, config).await
        }
    }
}

struct CertificateIdentity {
    sha256: String,
    serial_number: String,
    der: Vec<u8>,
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
        der,
    })
}

fn certificate_jwk_matches(jwk: &jsonwebtoken::jwk::Jwk, der: &[u8]) -> bool {
    let Ok((remaining, certificate)) = x509_parser::certificate::X509Certificate::from_der(der)
    else {
        return false;
    };
    remaining.is_empty() && verify_certificate_jwk_matches_spki(jwk, &certificate).is_ok()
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
