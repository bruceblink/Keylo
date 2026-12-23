//! Metadata contract for one verified certificate renewal signer result.
//!
//! This module defines the data that a future renewal worker must carry across
//! the signer boundary. It keeps the trust-domain name, request binding,
//! policy, CSR metadata, public artifact, signer result and validity together.
//! It does not call a signer, write scheduler state or persist a certificate.

use chrono::NaiveDateTime;

use crate::{
    private_ca_certificate_delivery::VerifiedCertificateArtifact,
    private_ca_csr::{CsrRequestedExtensions, VerifiedCertificateRequest},
    private_ca_issuance::{
        validate_verified_certificate_issuance, CertificateIssuanceError,
        VerifiedCertificateIssuance,
    },
    private_ca_policy::CertificateRequestPolicy,
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};

/// Stable errors returned while constructing the renewal signer contract.
#[derive(Debug)]
pub enum PrivateCaRenewalSignerInputError {
    RequestDigestInvalid,
    Issuance(CertificateIssuanceError),
}

impl PrivateCaRenewalSignerInputError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RequestDigestInvalid => "private_ca_renewal_signer_request_digest_invalid",
            Self::Issuance(error) => match error {
                CertificateIssuanceError::SubjectMismatch => "private_ca_issuance_subject_mismatch",
                CertificateIssuanceError::PublicKeyDigestMismatch => {
                    "private_ca_issuance_public_key_digest_mismatch"
                }
                CertificateIssuanceError::CertificateArtifactMismatch(_) => {
                    "private_ca_signer_issuance_artifact"
                }
                CertificateIssuanceError::Policy(_)
                | CertificateIssuanceError::PolicyContextMismatch(_)
                | CertificateIssuanceError::InvalidValidity => "private_ca_signer_issuance_policy",
                _ => "private_ca_renewal_signer_input_invalid",
            },
        }
    }
}

impl std::fmt::Display for PrivateCaRenewalSignerInputError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for PrivateCaRenewalSignerInputError {}

/// All metadata required to validate one renewal signer result.
///
/// The request digest is the SHA-256 digest of the verified CSR. The public
/// artifact and signer result are checked together. An existing certificate
/// digest cannot be used as the SPKI digest because the two values represent
/// different objects.
#[derive(Clone, Debug)]
pub struct PrivateCaRenewalSignerInput {
    sign_request: CertificateSignRequest,
    verified_request: VerifiedCertificateRequest,
    policy: CertificateRequestPolicy,
    requested_extensions: CsrRequestedExtensions,
    expected_spiffe_uri: Option<String>,
    signed: CertificateSignResult,
    artifact: VerifiedCertificateArtifact,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
}

/// Owned values used to construct one renewal signer input.
#[derive(Clone, Debug)]
pub struct PrivateCaRenewalSignerInputParts {
    pub sign_request: CertificateSignRequest,
    pub verified_request: VerifiedCertificateRequest,
    pub policy: CertificateRequestPolicy,
    pub requested_extensions: CsrRequestedExtensions,
    pub expected_spiffe_uri: Option<String>,
    pub signed: CertificateSignResult,
    pub artifact: VerifiedCertificateArtifact,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

impl PrivateCaRenewalSignerInput {
    /// Construct and validate the complete metadata contract.
    pub fn new(
        parts: PrivateCaRenewalSignerInputParts,
    ) -> Result<Self, PrivateCaRenewalSignerInputError> {
        if !is_sha256_digest(parts.verified_request.request_sha256()) {
            return Err(PrivateCaRenewalSignerInputError::RequestDigestInvalid);
        }
        let input = Self {
            sign_request: parts.sign_request,
            verified_request: parts.verified_request,
            policy: parts.policy,
            requested_extensions: parts.requested_extensions,
            expected_spiffe_uri: parts.expected_spiffe_uri,
            signed: parts.signed,
            artifact: parts.artifact,
            not_before: parts.not_before,
            not_after: parts.not_after,
        };
        input.validate()?;
        Ok(input)
    }

    pub fn sign_request(&self) -> &CertificateSignRequest {
        &self.sign_request
    }

    pub fn trust_domain(&self) -> &str {
        self.sign_request.trust_domain()
    }

    pub fn profile_id(&self) -> &str {
        self.sign_request.profile_id()
    }

    pub fn renewal_order_id(&self) -> &str {
        self.sign_request.order_id()
    }

    pub fn verified_request(&self) -> &VerifiedCertificateRequest {
        &self.verified_request
    }

    pub fn public_key_sha256(&self) -> &str {
        self.verified_request.public_key_sha256()
    }

    pub fn request_sha256(&self) -> &str {
        self.verified_request.request_sha256()
    }

    pub fn policy(&self) -> &CertificateRequestPolicy {
        &self.policy
    }

    pub fn requested_extensions(&self) -> &CsrRequestedExtensions {
        &self.requested_extensions
    }

    pub fn expected_spiffe_uri(&self) -> Option<&str> {
        self.expected_spiffe_uri.as_deref()
    }

    pub fn signed(&self) -> &CertificateSignResult {
        &self.signed
    }

    pub fn artifact(&self) -> &VerifiedCertificateArtifact {
        &self.artifact
    }

    pub fn not_before(&self) -> NaiveDateTime {
        self.not_before
    }

    pub fn not_after(&self) -> NaiveDateTime {
        self.not_after
    }

    /// Re-run all binding checks before handing the contract to a worker.
    pub fn validate(&self) -> Result<(), PrivateCaRenewalSignerInputError> {
        validate_verified_certificate_issuance(&self.as_verified_issuance())
            .map_err(PrivateCaRenewalSignerInputError::Issuance)
    }

    pub fn as_verified_issuance(&self) -> VerifiedCertificateIssuance<'_> {
        VerifiedCertificateIssuance {
            sign_request: &self.sign_request,
            verified_request: &self.verified_request,
            policy: &self.policy,
            requested_extensions: &self.requested_extensions,
            expected_spiffe_uri: self.expected_spiffe_uri.as_deref(),
            signed: &self.signed,
            artifact: &self.artifact,
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }
}

fn is_sha256_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value == value.to_ascii_lowercase()
}
