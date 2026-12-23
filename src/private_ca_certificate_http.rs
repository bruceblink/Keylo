//! HTTP response formatting for an already verified public certificate chain.
//!
//! This module only formats a [`VerifiedCertificatePemArtifact`] as an Axum
//! response. It does not register a route, perform authorization, read files,
//! query the database, or persist certificate material. Callers must invoke it
//! only after their handler has completed its own authorization checks.

use axum::{body::Body, response::Response};
use http::{header, HeaderValue, StatusCode};

use crate::private_ca_certificate_pem::VerifiedCertificatePemArtifact;

/// MIME type used for a PEM certificate chain response.
pub const CERTIFICATE_CHAIN_CONTENT_TYPE: &str = "application/pem-certificate-chain";

const CERTIFICATE_CHAIN_DISPOSITION: &str = "attachment; filename=\"certificate-chain.pem\"";

/// Format one verified public PEM artifact as a deterministic HTTP response.
///
/// The filename and headers are fixed values. No request value enters the
/// response, and the body contains only the owned public certificate PEM.
pub fn verified_certificate_pem_response(artifact: &VerifiedCertificatePemArtifact) -> Response {
    let mut response = Response::new(Body::from(artifact.chain_pem().to_vec()));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(CERTIFICATE_CHAIN_CONTENT_TYPE),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(CERTIFICATE_CHAIN_DISPOSITION),
    );
    response
}
