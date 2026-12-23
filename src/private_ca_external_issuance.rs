//! Composed external certificate issuance boundary.
//!
//! This module keeps the normal external issuance sequence in one API. It
//! verifies the CSR proof of possession and requested extensions, applies the
//! server profile policy, validates the public chain against the CSR and
//! signer result, and only then enters the existing atomic metadata commit.
//! It does not call a signer, persist certificate bytes, or replace the
//! lower-level synthetic issuance path.

use std::{error::Error, fmt};

use chrono::NaiveDateTime;
use sqlx::PgPool;
use x509_parser::prelude::ASN1Time;

use crate::{
    models::IssuedCertificate,
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_for_request_extensions_at, CertificateDeliveryError,
    },
    private_ca_csr::{verify_csr_and_extract_extensions, CsrError},
    private_ca_issuance::{
        submit_verified_certificate_issuance, CertificateIssuanceError, VerifiedCertificateIssuance,
    },
    private_ca_policy::{CertificateRequestPolicy, PolicyError},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};

/// Errors returned before or during composed external issuance.
#[derive(Debug)]
pub enum ExternalCertificateIssuanceError {
    Csr(CsrError),
    Policy(PolicyError),
    Delivery(CertificateDeliveryError),
    Submission(CertificateIssuanceError),
}

/// Inputs for one composed external issuance attempt.
#[derive(Clone, Copy, Debug)]
pub struct ExternalCertificateIssuanceInput<'a> {
    pub sign_request: &'a CertificateSignRequest,
    pub policy: &'a CertificateRequestPolicy,
    pub expected_spiffe_uri: Option<&'a str>,
    pub csr_der: &'a [u8],
    pub chain: &'a [&'a [u8]],
    pub signed: &'a CertificateSignResult,
    pub at: ASN1Time,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

impl fmt::Display for ExternalCertificateIssuanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Csr(error) => write!(formatter, "private_ca_external_issuance_csr:{error}"),
            Self::Policy(error) => {
                write!(formatter, "private_ca_external_issuance_policy:{error}")
            }
            Self::Delivery(error) => {
                write!(formatter, "private_ca_external_issuance_delivery:{error}")
            }
            Self::Submission(error) => {
                write!(formatter, "private_ca_external_issuance_submission:{error}")
            }
        }
    }
}

impl Error for ExternalCertificateIssuanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Csr(error) => Some(error),
            Self::Policy(error) => Some(error),
            Self::Delivery(error) => Some(error),
            Self::Submission(error) => Some(error),
        }
    }
}

/// Verify one CSR and public chain, then atomically submit the external result.
///
/// All parsing, profile and chain checks happen before the database submission
/// function is called. The chain and CSR slices are borrowed only for this
/// call; no certificate, CSR, or private key bytes are persisted.
pub async fn submit_external_certificate_issuance_from_der(
    pool: &PgPool,
    input: &ExternalCertificateIssuanceInput<'_>,
) -> Result<IssuedCertificate, ExternalCertificateIssuanceError> {
    let (verified_request, requested_extensions) = verify_csr_and_extract_extensions(input.csr_der)
        .map_err(ExternalCertificateIssuanceError::Csr)?;
    input
        .policy
        .validate_csr_extensions_with_expected_spiffe_uri(
            &requested_extensions,
            input.expected_spiffe_uri,
        )
        .map_err(ExternalCertificateIssuanceError::Policy)?;
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        input.chain,
        input.signed.certificate_sha256(),
        &verified_request,
        &requested_extensions,
        input.at,
    )
    .map_err(ExternalCertificateIssuanceError::Delivery)?;
    let issuance = VerifiedCertificateIssuance {
        sign_request: input.sign_request,
        verified_request: &verified_request,
        policy: input.policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: input.expected_spiffe_uri,
        signed: input.signed,
        artifact: &artifact,
        not_before: input.not_before,
        not_after: input.not_after,
    };
    submit_verified_certificate_issuance(pool, &issuance)
        .await
        .map_err(ExternalCertificateIssuanceError::Submission)
}
