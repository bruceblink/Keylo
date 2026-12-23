//! Unix-only execution adapter for the metadata-only private CA signer.
//!
//! The adapter is the narrow call boundary between an already verified CSR
//! request and the protected signer IPC client. It validates the subject and
//! SPKI digest binding before opening the socket, then delegates one request
//! to [`PrivateCaSignerClient`]. It never reads or stores CSR, certificate,
//! PEM, private-key, or credential material.

#![cfg(unix)]

use std::{error::Error, fmt};

use crate::{
    private_ca_csr::VerifiedCertificateRequest,
    private_ca_issuance::{validate_request_binding, CertificateIssuanceError},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
};

/// Stable fallback code for a binding failure that is not one of the two
/// request metadata mismatches currently returned by the issuance helper.
pub const PRIVATE_CA_SIGNER_EXECUTION_BINDING: &str = "private_ca_signer_execution_binding";

/// Errors returned by the signer execution adapter.
#[derive(Debug)]
pub enum PrivateCaSignerExecutionError {
    /// The verified CSR metadata did not match the server-side sign request.
    /// The signer client is not called for this error.
    RequestBinding(CertificateIssuanceError),
    /// The protected signer IPC client could not complete the request.
    Client(PrivateCaSignerClientError),
}

impl PrivateCaSignerExecutionError {
    /// Return the stable code suitable for logs or scheduler error metadata.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RequestBinding(CertificateIssuanceError::SubjectMismatch) => {
                "private_ca_issuance_subject_mismatch"
            }
            Self::RequestBinding(CertificateIssuanceError::PublicKeyDigestMismatch) => {
                "private_ca_issuance_public_key_digest_mismatch"
            }
            Self::RequestBinding(_) => PRIVATE_CA_SIGNER_EXECUTION_BINDING,
            Self::Client(error) => error.code(),
        }
    }

    /// Whether the caller may retry this request.
    ///
    /// Request binding failures are permanent. Client connect, stream I/O and
    /// timeout failures retain the client's retry classification; protocol
    /// and invalid-result failures remain permanent.
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::RequestBinding(_) => false,
            Self::Client(error) => error.is_retryable(),
        }
    }
}

impl fmt::Display for PrivateCaSignerExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaSignerExecutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RequestBinding(error) => Some(error),
            Self::Client(error) => Some(error),
        }
    }
}

/// Validate one request binding and execute one metadata-only signer call.
///
/// Binding is deliberately performed before `client.sign`, so a subject or
/// public-key mismatch fails without connecting to the signer socket.
pub async fn execute_private_ca_signing(
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    client: &PrivateCaSignerClient,
) -> Result<CertificateSignResult, PrivateCaSignerExecutionError> {
    validate_request_binding(sign_request, verified_request)
        .map_err(PrivateCaSignerExecutionError::RequestBinding)?;
    client
        .sign(sign_request)
        .await
        .map_err(PrivateCaSignerExecutionError::Client)
}

/// Descriptive alias for callers that use the shorter signing error name.
pub type PrivateCaSigningExecutionError = PrivateCaSignerExecutionError;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_ca_signer::SignerBoundaryError;

    #[test]
    fn binding_and_client_error_classes_have_stable_codes() {
        let binding = PrivateCaSignerExecutionError::RequestBinding(
            CertificateIssuanceError::SubjectMismatch,
        );
        assert_eq!(binding.code(), "private_ca_issuance_subject_mismatch");
        assert!(!binding.is_retryable());

        let client = PrivateCaSignerExecutionError::Client(
            PrivateCaSignerClientError::InvalidResult(SignerBoundaryError::InvalidDigest),
        );
        assert_eq!(client.code(), "private_ca_signer_client_result_invalid");
        assert!(!client.is_retryable());
    }
}
