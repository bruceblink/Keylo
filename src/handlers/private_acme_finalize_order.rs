//! ACME finalize and certificate-resource HTTP protocol handling.

use super::{
    private_acme_order_auth::validate_account_jws_request,
    private_acme_support::{database_problem, problem, set_acme_headers},
};
use crate::{
    db,
    private_acme::{PrivateAcmeServiceConfig, PRIVATE_ACME_ORDER_PATH},
    private_acme_certificate::ACME_CERTIFICATE_CHAIN_MEDIA_TYPE,
    state::AppState,
};
use axum::{
    body::Body,
    extract::{Extension, Path, Request, State},
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

const PROBLEM_MALFORMED: &str = "urn:ietf:params:acme:error:malformed";
const PROBLEM_BAD_CSR: &str = "urn:ietf:params:acme:error:badCSR";
const PROBLEM_ORDER_NOT_FOUND: &str = "urn:ietf:params:acme:error:orderNotFound";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizePayload {
    csr: String,
}

/// Accept one account-signed CSR and delegate only verified metadata to issuance logic.
pub async fn finalize_order(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Path(order_id): Path<String>,
    request: Request,
) -> Response {
    let path = format!("{PRIVATE_ACME_ORDER_PATH}{order_id}/finalize");
    let endpoint_url = config.finalize_url(&order_id);
    let verified =
        match validate_account_jws_request(&state, &config, request, &path, &endpoint_url).await {
            Ok(verified) => verified,
            Err(response) => return *response,
        };
    if !super::private_acme::consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return super::private_acme_support::bad_nonce(&state, &config).await;
    }
    let payload: FinalizePayload = match serde_json::from_slice(&verified.payload) {
        Ok(payload) => payload,
        Err(_) => {
            return acme_problem(
                &state,
                &config,
                StatusCode::BAD_REQUEST,
                PROBLEM_MALFORMED,
                true,
            )
            .await
        }
    };
    let csr_der = match decode_csr(&payload.csr) {
        Some(csr_der) => csr_der,
        None => {
            return acme_problem(
                &state,
                &config,
                StatusCode::BAD_REQUEST,
                PROBLEM_BAD_CSR,
                true,
            )
            .await
        }
    };
    let csr = match crate::private_acme_finalize::verify_acme_finalize_csr(&csr_der) {
        Ok(csr) => csr,
        Err(_) => {
            return acme_problem(
                &state,
                &config,
                StatusCode::BAD_REQUEST,
                PROBLEM_BAD_CSR,
                true,
            )
            .await
        }
    };
    super::private_acme_finalize_signing::process_finalize(
        &state,
        &config,
        &verified.account_id,
        &order_id,
        &csr_der,
        &csr,
    )
    .await
}

/// Return only the immutable, previously verified leaf-first PEM chain.
pub async fn certificate(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Path(order_id): Path<String>,
    request: Request,
) -> Response {
    let path = format!("{PRIVATE_ACME_ORDER_PATH}{order_id}/certificate");
    let endpoint_url = config.certificate_url(&order_id);
    let verified =
        match validate_account_jws_request(&state, &config, request, &path, &endpoint_url).await {
            Ok(verified) => verified,
            Err(response) => return *response,
        };
    if !super::private_acme::consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return super::private_acme_support::bad_nonce(&state, &config).await;
    }
    if !verified.payload.is_empty() {
        return acme_problem(
            &state,
            &config,
            StatusCode::BAD_REQUEST,
            PROBLEM_MALFORMED,
            true,
        )
        .await;
    }
    let Some(pool) = state.db.as_deref() else {
        return database_problem(&state, &config).await;
    };
    let certificate = match db::get_private_acme_certificate(
        pool,
        config.trust_domain_id(),
        &verified.account_id,
        &order_id,
    )
    .await
    {
        Ok(Some(certificate)) => certificate,
        Ok(None) => {
            return acme_problem(
                &state,
                &config,
                StatusCode::NOT_FOUND,
                PROBLEM_ORDER_NOT_FOUND,
                true,
            )
            .await
        }
        Err(_) => return database_problem(&state, &config).await,
    };
    let nonce = match db::issue_private_acme_nonce(pool, config.trust_domain_id(), 300).await {
        Ok(nonce) => nonce,
        Err(_) => return database_problem(&state, &config).await,
    };
    let mut response = Response::new(Body::from(certificate.chain_pem));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(ACME_CERTIFICATE_CHAIN_MEDIA_TYPE),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    set_acme_headers(&mut response, &config, Some(&nonce));
    response
}

fn decode_csr(encoded: &str) -> Option<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > 90 * 1024 {
        return None;
    }
    let der = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    (der.len() <= crate::private_ca_csr::MAX_CSR_DER_LENGTH).then_some(der)
}

async fn acme_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    status: StatusCode,
    problem_type: &'static str,
    include_nonce: bool,
) -> Response {
    problem(
        Some(state),
        config,
        status,
        problem_type,
        "The ACME request could not be completed with the configured issuance policy.",
        include_nonce,
    )
    .await
}
