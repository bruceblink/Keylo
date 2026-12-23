//! Bind an external CRL signer result to a verified public artifact.
//!
//! The signer result contains only bounded public metadata. This module does
//! not execute a signer, read a private key, persist CRL bytes, or generate a
//! CRL. Callers must provide the complete public DER and issuer certificate;
//! the binding function verifies those bytes before accepting signer metadata.

use std::{error::Error, fmt};

use sha2::{Digest, Sha256};

use crate::models::CertificateRevocationListSnapshot;
use crate::private_ca_crl_artifact::{
    verify_private_ca_crl_artifact_with_issuer_and_metadata, CrlArtifactMetadata,
    PrivateCaCrlArtifactError, VerifiedCrlArtifact, MAX_CRL_ISSUER_TEXT_BYTES,
};

/// Maximum number of revoked entries that a signer result may claim.
pub const MAX_CRL_SIGNER_ENTRY_COUNT: usize = 1_000_000;
/// Maximum public CRL DER accepted by the signer result binding boundary.
pub const MAX_CRL_SIGNER_DER_BYTES: usize = 256 * 1024;
/// Maximum issuer certificate DER accepted by the signer result binding.
pub const MAX_CRL_SIGNER_ISSUER_DER_BYTES: usize = 256 * 1024;

/// Stable error returned when a signer result digest is empty or malformed.
pub const PRIVATE_CA_CRL_SIGNER_DIGEST_INVALID: &str = "private_ca_crl_signer_digest_invalid";
/// Stable error returned when a signer result metadata field is invalid.
pub const PRIVATE_CA_CRL_SIGNER_METADATA_INVALID: &str = "private_ca_crl_signer_metadata_invalid";
/// Stable error returned when a signer result entry count is too large.
pub const PRIVATE_CA_CRL_SIGNER_ENTRY_COUNT_INVALID: &str =
    "private_ca_crl_signer_entry_count_invalid";
/// Stable error returned when the public CRL DER is empty or too large.
pub const PRIVATE_CA_CRL_SIGNER_DER_INVALID: &str = "private_ca_crl_signer_der_invalid";
/// Stable error returned when the public CRL DER exceeds the bound.
pub const PRIVATE_CA_CRL_SIGNER_DER_TOO_LARGE: &str = "private_ca_crl_signer_der_too_large";
/// Stable error returned when the issuer certificate DER is empty or too large.
pub const PRIVATE_CA_CRL_SIGNER_ISSUER_DER_INVALID: &str =
    "private_ca_crl_signer_issuer_der_invalid";
/// Stable error returned when issuer certificate DER exceeds the bound.
pub const PRIVATE_CA_CRL_SIGNER_ISSUER_DER_TOO_LARGE: &str =
    "private_ca_crl_signer_issuer_der_too_large";
/// Stable error returned when the signer result digest differs from the DER.
pub const PRIVATE_CA_CRL_SIGNER_ARTIFACT_DIGEST_MISMATCH: &str =
    "private_ca_crl_signer_artifact_digest_mismatch";
/// Stable error returned when the signer result snapshot fingerprint differs.
pub const PRIVATE_CA_CRL_SIGNER_SNAPSHOT_DIGEST_MISMATCH: &str =
    "private_ca_crl_signer_snapshot_digest_mismatch";
/// Stable error returned when the signer result entry count differs.
pub const PRIVATE_CA_CRL_SIGNER_ENTRY_COUNT_MISMATCH: &str =
    "private_ca_crl_signer_entry_count_mismatch";
/// Stable error returned when the issuer certificate digest differs.
pub const PRIVATE_CA_CRL_SIGNER_ISSUER_DIGEST_MISMATCH: &str =
    "private_ca_crl_signer_issuer_digest_mismatch";

/// Bounded public metadata returned by a CRL signer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrlSignerResult {
    artifact_sha256: String,
    snapshot_sha256: String,
    issuer_certificate_sha256: String,
    snapshot_entry_count: usize,
    metadata: CrlArtifactMetadata,
}

impl CrlSignerResult {
    /// Construct a result after validating every public metadata field.
    pub fn new(
        artifact_sha256: &str,
        snapshot_sha256: &str,
        issuer_certificate_sha256: &str,
        snapshot_entry_count: usize,
        metadata: CrlArtifactMetadata,
    ) -> Result<Self, CrlSignerResultError> {
        Ok(Self {
            artifact_sha256: normalize_digest(artifact_sha256)?,
            snapshot_sha256: normalize_digest(snapshot_sha256)?,
            issuer_certificate_sha256: normalize_digest(issuer_certificate_sha256)?,
            snapshot_entry_count: validate_entry_count(snapshot_entry_count)?,
            metadata: validate_metadata(metadata)?,
        })
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }

    pub fn issuer_certificate_sha256(&self) -> &str {
        &self.issuer_certificate_sha256
    }

    pub fn snapshot_entry_count(&self) -> usize {
        self.snapshot_entry_count
    }

    pub fn metadata(&self) -> &CrlArtifactMetadata {
        &self.metadata
    }
}

/// Stable failures for signer result validation and artifact binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrlSignerResultError {
    DigestInvalid,
    MetadataInvalid,
    EntryCountInvalid,
    DerInvalid,
    DerTooLarge,
    IssuerDerInvalid,
    IssuerDerTooLarge,
    ArtifactDigestMismatch,
    SnapshotDigestMismatch,
    EntryCountMismatch,
    IssuerDigestMismatch,
    Artifact(PrivateCaCrlArtifactError),
}

impl CrlSignerResultError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DigestInvalid => PRIVATE_CA_CRL_SIGNER_DIGEST_INVALID,
            Self::MetadataInvalid => PRIVATE_CA_CRL_SIGNER_METADATA_INVALID,
            Self::EntryCountInvalid => PRIVATE_CA_CRL_SIGNER_ENTRY_COUNT_INVALID,
            Self::DerInvalid => PRIVATE_CA_CRL_SIGNER_DER_INVALID,
            Self::DerTooLarge => PRIVATE_CA_CRL_SIGNER_DER_TOO_LARGE,
            Self::IssuerDerInvalid => PRIVATE_CA_CRL_SIGNER_ISSUER_DER_INVALID,
            Self::IssuerDerTooLarge => PRIVATE_CA_CRL_SIGNER_ISSUER_DER_TOO_LARGE,
            Self::ArtifactDigestMismatch => PRIVATE_CA_CRL_SIGNER_ARTIFACT_DIGEST_MISMATCH,
            Self::SnapshotDigestMismatch => PRIVATE_CA_CRL_SIGNER_SNAPSHOT_DIGEST_MISMATCH,
            Self::EntryCountMismatch => PRIVATE_CA_CRL_SIGNER_ENTRY_COUNT_MISMATCH,
            Self::IssuerDigestMismatch => PRIVATE_CA_CRL_SIGNER_ISSUER_DIGEST_MISMATCH,
            Self::Artifact(error) => error.code(),
        }
    }
}

impl fmt::Display for CrlSignerResultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CrlSignerResultError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Artifact(error) => Some(error),
            _ => None,
        }
    }
}

/// Verify the public CRL and bind it to a signer result in one fail-closed
/// operation. The returned artifact owns only public DER and bounded metadata.
pub fn bind_verified_crl_signer_result(
    der: &[u8],
    issuer_der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
    signer_result: &CrlSignerResult,
) -> Result<VerifiedCrlArtifact, CrlSignerResultError> {
    validate_der_input(
        der,
        MAX_CRL_SIGNER_DER_BYTES,
        CrlSignerResultError::DerInvalid,
        CrlSignerResultError::DerTooLarge,
    )?;
    validate_der_input(
        issuer_der,
        MAX_CRL_SIGNER_ISSUER_DER_BYTES,
        CrlSignerResultError::IssuerDerInvalid,
        CrlSignerResultError::IssuerDerTooLarge,
    )?;
    let artifact = verify_private_ca_crl_artifact_with_issuer_and_metadata(
        der,
        issuer_der,
        snapshot,
        Some(signer_result.metadata()),
    )
    .map_err(CrlSignerResultError::Artifact)?;
    let issuer_sha256 = hex::encode(Sha256::digest(issuer_der));
    if issuer_sha256 != signer_result.issuer_certificate_sha256() {
        return Err(CrlSignerResultError::IssuerDigestMismatch);
    }
    if artifact.artifact_sha256() != signer_result.artifact_sha256() {
        return Err(CrlSignerResultError::ArtifactDigestMismatch);
    }
    if artifact.snapshot_sha256() != signer_result.snapshot_sha256() {
        return Err(CrlSignerResultError::SnapshotDigestMismatch);
    }
    if artifact.snapshot_entry_count() != signer_result.snapshot_entry_count() {
        return Err(CrlSignerResultError::EntryCountMismatch);
    }
    Ok(artifact)
}

fn normalize_digest(value: &str) -> Result<String, CrlSignerResultError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CrlSignerResultError::DigestInvalid);
    }
    Ok(value.to_owned())
}

fn validate_entry_count(value: usize) -> Result<usize, CrlSignerResultError> {
    if value > MAX_CRL_SIGNER_ENTRY_COUNT {
        return Err(CrlSignerResultError::EntryCountInvalid);
    }
    Ok(value)
}

fn validate_metadata(
    value: CrlArtifactMetadata,
) -> Result<CrlArtifactMetadata, CrlSignerResultError> {
    if value.issuer.trim().is_empty()
        || value.issuer.len() > MAX_CRL_ISSUER_TEXT_BYTES
        || value.issuer.chars().any(char::is_control)
        || value
            .next_update
            .is_some_and(|next| next < value.this_update)
    {
        return Err(CrlSignerResultError::MetadataInvalid);
    }
    Ok(value)
}

fn validate_der_input(
    value: &[u8],
    max_bytes: usize,
    empty_error: CrlSignerResultError,
    too_large_error: CrlSignerResultError,
) -> Result<(), CrlSignerResultError> {
    if value.is_empty() {
        return Err(empty_error);
    }
    if value.len() > max_bytes {
        return Err(too_large_error);
    }
    Ok(())
}
