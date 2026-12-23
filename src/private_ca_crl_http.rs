//! HTTP response formatting for an already verified public CRL PEM artifact.
//!
//! This boundary only copies the owned PEM bytes into an Axum response. It
//! does not read request data, query the database, perform authorization,
//! register a route, persist CRL material, or sign a CRL. Callers must invoke
//! it only after their own authorization and artifact verification steps.

use axum::{body::Body, response::Response};
use http::{header, HeaderValue, StatusCode};

use crate::private_ca_crl_pem::VerifiedCrlPemArtifact;

/// Media type used for an RFC 7468 textual PEM response body.
///
/// `application/x-pem-file` is the established HTTP convention for PEM
/// textual encodings. The fixed `.pem` filename identifies the downloaded
/// representation as one public X.509 CRL.
pub const CRL_CONTENT_TYPE: &str = "application/x-pem-file";

const CRL_DISPOSITION: &str = "attachment; filename=\"certificate-revocation-list.pem\"";

/// Format one verified public CRL PEM artifact as a deterministic response.
///
/// The filename and headers are fixed values. No request value enters the
/// response, and the body contains only the owned public CRL PEM.
pub fn verified_crl_pem_response(artifact: &VerifiedCrlPemArtifact) -> Response {
    let mut response = Response::new(Body::from(artifact.crl_pem().to_vec()));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(CRL_CONTENT_TYPE),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(CRL_DISPOSITION),
    );
    response
}
