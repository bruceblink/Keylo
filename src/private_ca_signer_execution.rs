//! Unix-only execution adapter for the metadata-only private CA signer.
//!
//! The adapter is the narrow call boundary between an already verified CSR
//! request and the protected signer IPC client. It validates the subject and
//! SPKI digest binding before opening the socket, then delegates one request
//! to [`PrivateCaSignerClient`]. It never reads or stores CSR, certificate,
//! PEM, private-key, or credential material.

#![cfg(unix)]

use std::{error::Error, fmt};

use chrono::NaiveDateTime;
use sqlx::PgPool;

use crate::{
    models::IssuedCertificate,
    private_ca_certificate_delivery::VerifiedCertificateArtifact,
    private_ca_csr::CsrRequestedExtensions,
    private_ca_csr::VerifiedCertificateRequest,
    private_ca_issuance::{
        submit_verified_certificate_issuance, validate_request_binding, CertificateIssuanceError,
        VerifiedCertificateIssuance,
    },
    private_ca_policy::CertificateRequestPolicy,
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

/// Errors returned when a protected signer result is submitted to the
/// verified external-provider issuance boundary.
///
/// Request binding, policy and artifact failures are permanent validation
/// failures.  Only the protected client's connect/read/write/timeout classes
/// are retryable.  The database submission remains a permanent failure here:
/// callers must use the existing issuance idempotency and order state to
/// decide whether a later attempt is safe.
#[derive(Debug)]
pub enum PrivateCaSignerIssuanceError {
    /// The verified CSR metadata did not match the sign request.
    RequestBinding(CertificateIssuanceError),
    /// The protected Unix signer client failed.
    Client(PrivateCaSignerClientError),
    /// The public certificate artifact did not match the signer metadata or
    /// the verified CSR identity.
    Artifact(CertificateIssuanceError),
    /// The policy, expected SPIFFE URI, or requested validity was rejected.
    Policy(CertificateIssuanceError),
    /// The external-provider metadata transaction failed after all local
    /// validation passed.
    Submission(CertificateIssuanceError),
}

impl PrivateCaSignerIssuanceError {
    /// Return a stable category code suitable for scheduler metadata and
    /// logs.  The nested issuance error remains available through `source`.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RequestBinding(CertificateIssuanceError::SubjectMismatch) => {
                "private_ca_issuance_subject_mismatch"
            }
            Self::RequestBinding(CertificateIssuanceError::PublicKeyDigestMismatch) => {
                "private_ca_issuance_public_key_digest_mismatch"
            }
            Self::RequestBinding(_) => PRIVATE_CA_SIGNER_EXECUTION_BINDING,
            Self::Client(error) => error.code(),
            Self::Artifact(_) => "private_ca_signer_issuance_artifact",
            Self::Policy(_) => "private_ca_signer_issuance_policy",
            Self::Submission(_) => "private_ca_signer_issuance_submission",
        }
    }

    /// Only signer client connect/read/write/timeout failures are retryable.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Client(error) if error.is_retryable())
    }
}

impl fmt::Display for PrivateCaSignerIssuanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaSignerIssuanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RequestBinding(error)
            | Self::Artifact(error)
            | Self::Policy(error)
            | Self::Submission(error) => Some(error),
            Self::Client(error) => Some(error),
        }
    }
}

impl From<PrivateCaSignerExecutionError> for PrivateCaSignerIssuanceError {
    fn from(error: PrivateCaSignerExecutionError) -> Self {
        match error {
            PrivateCaSignerExecutionError::RequestBinding(error) => Self::RequestBinding(error),
            PrivateCaSignerExecutionError::Client(error) => Self::Client(error),
        }
    }
}

fn classify_issuance_submission_error(
    error: CertificateIssuanceError,
) -> PrivateCaSignerIssuanceError {
    match error {
        CertificateIssuanceError::SubjectMismatch
        | CertificateIssuanceError::PublicKeyDigestMismatch => {
            PrivateCaSignerIssuanceError::RequestBinding(error)
        }
        CertificateIssuanceError::CertificateArtifactMismatch(_) => {
            PrivateCaSignerIssuanceError::Artifact(error)
        }
        CertificateIssuanceError::Policy(_)
        | CertificateIssuanceError::PolicyContextMismatch(_)
        | CertificateIssuanceError::InvalidValidity => PrivateCaSignerIssuanceError::Policy(error),
        other => PrivateCaSignerIssuanceError::Submission(other),
    }
}

/// Inputs for one protected signer request and verified issuance submission.
///
/// Every field is borrowed metadata.  The adapter never accepts certificate,
/// CSR, PEM or private-key bytes.
#[derive(Clone, Copy, Debug)]
pub struct CertificateSignerIssuance<'a> {
    pub sign_request: &'a CertificateSignRequest,
    pub verified_request: &'a VerifiedCertificateRequest,
    pub policy: &'a CertificateRequestPolicy,
    pub requested_extensions: &'a CsrRequestedExtensions,
    pub expected_spiffe_uri: Option<&'a str>,
    pub artifact: &'a VerifiedCertificateArtifact,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
    pub client: &'a PrivateCaSignerClient,
}

/// Execute one protected Unix signer request and submit its verified public
/// certificate metadata in the existing external-provider transaction.
///
/// The request binding check happens before the socket is opened through
/// [`execute_private_ca_signing`].  Once a signer result is returned, this
/// function constructs [`VerifiedCertificateIssuance`] and delegates all
/// policy, CSR-extension, artifact, validity and database checks to
/// [`submit_verified_certificate_issuance`].  Only borrowed metadata crosses
/// this adapter; DER, PEM, CSR and private-key bytes are neither read nor
/// retained here.
pub async fn submit_verified_certificate_issuance_with_signer_client(
    pool: &PgPool,
    input: &CertificateSignerIssuance<'_>,
) -> Result<IssuedCertificate, PrivateCaSignerIssuanceError> {
    let signed =
        execute_private_ca_signing(input.sign_request, input.verified_request, input.client)
            .await
            .map_err(PrivateCaSignerIssuanceError::from)?;
    let issuance = VerifiedCertificateIssuance {
        sign_request: input.sign_request,
        verified_request: input.verified_request,
        policy: input.policy,
        requested_extensions: input.requested_extensions,
        expected_spiffe_uri: input.expected_spiffe_uri,
        signed: &signed,
        artifact: input.artifact,
        not_before: input.not_before,
        not_after: input.not_after,
    };
    submit_verified_certificate_issuance(pool, &issuance)
        .await
        .map_err(classify_issuance_submission_error)
}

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

    #[test]
    fn issuance_error_classes_have_stable_codes_and_retryability() {
        let artifact = PrivateCaSignerIssuanceError::Artifact(
            CertificateIssuanceError::CertificateArtifactMismatch("serial_number"),
        );
        assert_eq!(artifact.code(), "private_ca_signer_issuance_artifact");
        assert!(!artifact.is_retryable());

        let policy = PrivateCaSignerIssuanceError::Policy(
            CertificateIssuanceError::PolicyContextMismatch("profile_id"),
        );
        assert_eq!(policy.code(), "private_ca_signer_issuance_policy");
        assert!(!policy.is_retryable());

        let client = PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Timeout);
        assert_eq!(client.code(), "private_ca_signer_client_timeout");
        assert!(client.is_retryable());

        let peer = PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Protocol(
            crate::private_ca_signer_ipc::SignerIpcError::PeerIdentityMismatch {
                expected: 1,
                actual: 2,
            },
        ));
        assert_eq!(peer.code(), "private_ca_signer_client_protocol");
        assert!(!peer.is_retryable());
    }
}
