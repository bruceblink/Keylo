//! Bind a public DER CRL to the metadata-only T5.10 revocation snapshot.
//!
//! This boundary parses one complete X.509 CRL, compares its revoked serials
//! with the snapshot, and returns an owned public DER artifact. When an issuer
//! certificate is supplied, it also binds the CRL issuer name to the issuer
//! subject and verifies the CRL signature with the issuer public key. It does
//! not persist the artifact, read a private key, generate a CRL, or distribute
//! revocation data.

use std::{collections::BTreeSet, error::Error, fmt};

use sha2::{Digest, Sha256};
use x509_parser::prelude::{parse_x509_crl, FromDer, X509Certificate};

use crate::models::{CertificateRevocationListSnapshot, CertificateRevocationListSnapshotError};

/// Maximum issuer text accepted in the bounded metadata comparison.
pub const MAX_CRL_ISSUER_TEXT_BYTES: usize = 4096;

/// Stable error returned when the supplied DER cannot be parsed as one CRL.
pub const PRIVATE_CA_CRL_ARTIFACT_DER_INVALID: &str = "private_ca_crl_artifact_der_invalid";
/// Stable error returned when valid DER is followed by another byte sequence.
pub const PRIVATE_CA_CRL_ARTIFACT_DER_TRAILING_BYTES: &str =
    "private_ca_crl_artifact_der_trailing_bytes";
/// Stable error returned when the supplied issuer certificate DER is invalid.
pub const PRIVATE_CA_CRL_ARTIFACT_ISSUER_DER_INVALID: &str =
    "private_ca_crl_artifact_issuer_der_invalid";
/// Stable error returned when issuer certificate DER has trailing bytes.
pub const PRIVATE_CA_CRL_ARTIFACT_ISSUER_DER_TRAILING_BYTES: &str =
    "private_ca_crl_artifact_issuer_der_trailing_bytes";
/// Stable error returned when the T5.10 snapshot is not valid metadata.
pub const PRIVATE_CA_CRL_ARTIFACT_SNAPSHOT_INVALID: &str =
    "private_ca_crl_artifact_snapshot_invalid";
/// Stable error returned when a snapshot or CRL repeats a revoked serial.
pub const PRIVATE_CA_CRL_ARTIFACT_DUPLICATE_SERIAL: &str =
    "private_ca_crl_artifact_duplicate_serial";
/// Stable error returned when the CRL count differs from the snapshot count.
pub const PRIVATE_CA_CRL_ARTIFACT_ENTRY_COUNT_MISMATCH: &str =
    "private_ca_crl_artifact_entry_count_mismatch";
/// Stable error returned when the CRL and snapshot serial sets differ.
pub const PRIVATE_CA_CRL_ARTIFACT_SERIAL_SET_MISMATCH: &str =
    "private_ca_crl_artifact_serial_set_mismatch";
/// Stable error returned when bounded expected metadata is invalid.
pub const PRIVATE_CA_CRL_ARTIFACT_METADATA_INVALID: &str =
    "private_ca_crl_artifact_metadata_invalid";
/// Stable error returned when the expected issuer differs from the CRL issuer.
pub const PRIVATE_CA_CRL_ARTIFACT_ISSUER_MISMATCH: &str = "private_ca_crl_artifact_issuer_mismatch";
/// Stable error returned when CRL issuer and issuer certificate subject names
/// differ in their encoded X.509 `Name` values.
pub const PRIVATE_CA_CRL_ARTIFACT_ISSUER_NAME_MISMATCH: &str =
    "private_ca_crl_artifact_issuer_name_mismatch";
/// Stable error returned when the CRL signature does not verify with the
/// supplied issuer certificate public key.
pub const PRIVATE_CA_CRL_ARTIFACT_SIGNATURE_INVALID: &str =
    "private_ca_crl_artifact_signature_invalid";
/// Stable error returned when the expected thisUpdate differs from the CRL.
pub const PRIVATE_CA_CRL_ARTIFACT_THIS_UPDATE_MISMATCH: &str =
    "private_ca_crl_artifact_this_update_mismatch";
/// Stable error returned when the expected nextUpdate differs from the CRL.
pub const PRIVATE_CA_CRL_ARTIFACT_NEXT_UPDATE_MISMATCH: &str =
    "private_ca_crl_artifact_next_update_mismatch";

/// Bounded CRL metadata exposed for comparison at a caller-owned boundary.
///
/// `this_update` and `next_update` use the parser's Unix-second timestamp.
/// `next_update` is `None` when the CRL omits that optional field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrlArtifactMetadata {
    pub issuer: String,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

impl CrlArtifactMetadata {
    /// Validate the bounded issuer representation before comparing metadata.
    pub fn validate(&self) -> Result<(), PrivateCaCrlArtifactError> {
        if self.issuer.trim().is_empty()
            || self.issuer.len() > MAX_CRL_ISSUER_TEXT_BYTES
            || self.issuer.chars().any(char::is_control)
        {
            return Err(PrivateCaCrlArtifactError::MetadataInvalid);
        }
        Ok(())
    }
}

/// Owned public CRL artifact accepted after DER and T5.10 binding checks.
///
/// The artifact contains no signer key or database handle. `serial_numbers`
/// and the snapshot fields are metadata copies used by a later caller; they
/// do not constitute a signature or a fresh revocation source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCrlArtifact {
    der: Vec<u8>,
    artifact_sha256: String,
    snapshot_sha256: String,
    snapshot_entry_count: usize,
    serial_numbers: Vec<String>,
    metadata: CrlArtifactMetadata,
}

impl VerifiedCrlArtifact {
    /// Return the owned public CRL DER.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Return the lowercase SHA-256 digest of the owned CRL DER.
    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    /// Return the T5.10 canonical snapshot fingerprint.
    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }

    /// Return the number of revoked entries bound to the snapshot.
    pub fn snapshot_entry_count(&self) -> usize {
        self.snapshot_entry_count
    }

    /// Return the bound serial metadata in parser canonical form.
    pub fn serial_numbers(&self) -> &[String] {
        &self.serial_numbers
    }

    /// Return bounded issuer and update-time metadata parsed from the CRL.
    pub fn metadata(&self) -> &CrlArtifactMetadata {
        &self.metadata
    }
}

/// Stable failures for the CRL artifact binding boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivateCaCrlArtifactError {
    DerInvalid,
    DerTrailingBytes,
    IssuerDerInvalid,
    IssuerDerTrailingBytes,
    SnapshotInvalid(CertificateRevocationListSnapshotError),
    DuplicateSerial,
    EntryCountMismatch,
    SerialSetMismatch,
    MetadataInvalid,
    IssuerMismatch,
    IssuerNameMismatch,
    SignatureInvalid,
    ThisUpdateMismatch,
    NextUpdateMismatch,
}

impl PrivateCaCrlArtifactError {
    /// Return the stable category used in logs and caller decisions.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DerInvalid => PRIVATE_CA_CRL_ARTIFACT_DER_INVALID,
            Self::DerTrailingBytes => PRIVATE_CA_CRL_ARTIFACT_DER_TRAILING_BYTES,
            Self::IssuerDerInvalid => PRIVATE_CA_CRL_ARTIFACT_ISSUER_DER_INVALID,
            Self::IssuerDerTrailingBytes => PRIVATE_CA_CRL_ARTIFACT_ISSUER_DER_TRAILING_BYTES,
            Self::SnapshotInvalid(_) => PRIVATE_CA_CRL_ARTIFACT_SNAPSHOT_INVALID,
            Self::DuplicateSerial => PRIVATE_CA_CRL_ARTIFACT_DUPLICATE_SERIAL,
            Self::EntryCountMismatch => PRIVATE_CA_CRL_ARTIFACT_ENTRY_COUNT_MISMATCH,
            Self::SerialSetMismatch => PRIVATE_CA_CRL_ARTIFACT_SERIAL_SET_MISMATCH,
            Self::MetadataInvalid => PRIVATE_CA_CRL_ARTIFACT_METADATA_INVALID,
            Self::IssuerMismatch => PRIVATE_CA_CRL_ARTIFACT_ISSUER_MISMATCH,
            Self::IssuerNameMismatch => PRIVATE_CA_CRL_ARTIFACT_ISSUER_NAME_MISMATCH,
            Self::SignatureInvalid => PRIVATE_CA_CRL_ARTIFACT_SIGNATURE_INVALID,
            Self::ThisUpdateMismatch => PRIVATE_CA_CRL_ARTIFACT_THIS_UPDATE_MISMATCH,
            Self::NextUpdateMismatch => PRIVATE_CA_CRL_ARTIFACT_NEXT_UPDATE_MISMATCH,
        }
    }
}

impl fmt::Display for PrivateCaCrlArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlArtifactError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SnapshotInvalid(error) => Some(error),
            _ => None,
        }
    }
}

/// Parse and bind one complete public DER CRL to a T5.10 metadata snapshot.
pub fn verify_private_ca_crl_artifact(
    der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    verify_private_ca_crl_artifact_with_metadata(der, snapshot, None)
}

/// Parse and verify one complete public DER CRL against its issuer
/// certificate and a T5.10 metadata snapshot.
pub fn verify_private_ca_crl_artifact_with_issuer(
    der: &[u8],
    issuer_der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    verify_private_ca_crl_artifact_with_issuer_and_metadata(der, issuer_der, snapshot, None)
}

/// Parse and bind one CRL, optionally comparing bounded issuer and update
/// metadata supplied by the caller.
pub fn verify_private_ca_crl_artifact_with_metadata(
    der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
    expected_metadata: Option<&CrlArtifactMetadata>,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    verify_private_ca_crl_artifact_internal(der, snapshot, expected_metadata, None)
}

/// Parse and verify one CRL against an issuer certificate, optionally
/// comparing bounded issuer and update metadata supplied by the caller.
pub fn verify_private_ca_crl_artifact_with_issuer_and_metadata(
    der: &[u8],
    issuer_der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
    expected_metadata: Option<&CrlArtifactMetadata>,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    verify_private_ca_crl_artifact_internal(der, snapshot, expected_metadata, Some(issuer_der))
}

fn verify_private_ca_crl_artifact_internal(
    der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
    expected_metadata: Option<&CrlArtifactMetadata>,
    issuer_der: Option<&[u8]>,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    snapshot.validate().map_err(|error| match error {
        CertificateRevocationListSnapshotError::DuplicateSerial => {
            PrivateCaCrlArtifactError::DuplicateSerial
        }
        error => PrivateCaCrlArtifactError::SnapshotInvalid(error),
    })?;
    let snapshot_sha256 = snapshot
        .canonical_sha256()
        .map_err(PrivateCaCrlArtifactError::SnapshotInvalid)?;
    let snapshot_serials = unique_serials(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.serial_number.as_str()),
    )?;

    let (remaining, crl) =
        parse_x509_crl(der).map_err(|_| PrivateCaCrlArtifactError::DerInvalid)?;
    if !remaining.is_empty() {
        return Err(PrivateCaCrlArtifactError::DerTrailingBytes);
    }

    if let Some(issuer_der) = issuer_der {
        let issuer = parse_issuer_certificate(issuer_der)?;
        if crl.issuer().as_raw() != issuer.subject().as_raw() {
            return Err(PrivateCaCrlArtifactError::IssuerNameMismatch);
        }
        crl.verify_signature(issuer.public_key())
            .map_err(|_| PrivateCaCrlArtifactError::SignatureInvalid)?;
    }

    let crl_serials = unique_serials(
        crl.iter_revoked_certificates()
            .map(|entry| entry.raw_serial_as_string()),
    )?;
    if crl_serials.len() != snapshot_serials.len() {
        return Err(PrivateCaCrlArtifactError::EntryCountMismatch);
    }
    if crl_serials != snapshot_serials {
        return Err(PrivateCaCrlArtifactError::SerialSetMismatch);
    }

    let metadata = CrlArtifactMetadata {
        issuer: crl.issuer().to_string(),
        this_update: crl.last_update().timestamp(),
        next_update: crl.next_update().map(|value| value.timestamp()),
    };
    metadata.validate()?;
    compare_metadata(&metadata, expected_metadata)?;

    Ok(VerifiedCrlArtifact {
        der: der.to_vec(),
        artifact_sha256: hex::encode(Sha256::digest(der)),
        snapshot_sha256,
        snapshot_entry_count: snapshot_serials.len(),
        serial_numbers: snapshot_serials.into_iter().collect(),
        metadata,
    })
}

/// Short alias for callers that already operate in the private CA namespace.
pub fn verify_crl_artifact(
    der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    verify_private_ca_crl_artifact(der, snapshot)
}

/// Short alias for callers that already operate in the private CA namespace.
pub fn verify_crl_artifact_with_issuer(
    der: &[u8],
    issuer_der: &[u8],
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<VerifiedCrlArtifact, PrivateCaCrlArtifactError> {
    verify_private_ca_crl_artifact_with_issuer(der, issuer_der, snapshot)
}

fn parse_issuer_certificate<'a>(
    issuer_der: &'a [u8],
) -> Result<X509Certificate<'a>, PrivateCaCrlArtifactError> {
    let (remaining, issuer) = X509Certificate::from_der(issuer_der)
        .map_err(|_| PrivateCaCrlArtifactError::IssuerDerInvalid)?;
    if !remaining.is_empty() {
        return Err(PrivateCaCrlArtifactError::IssuerDerTrailingBytes);
    }
    Ok(issuer)
}

fn unique_serials<I, S>(serials: I) -> Result<BTreeSet<String>, PrivateCaCrlArtifactError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut unique = BTreeSet::new();
    for serial in serials {
        if !unique.insert(serial.as_ref().to_owned()) {
            return Err(PrivateCaCrlArtifactError::DuplicateSerial);
        }
    }
    Ok(unique)
}

fn compare_metadata(
    actual: &CrlArtifactMetadata,
    expected: Option<&CrlArtifactMetadata>,
) -> Result<(), PrivateCaCrlArtifactError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    expected.validate()?;
    if actual.issuer != expected.issuer {
        return Err(PrivateCaCrlArtifactError::IssuerMismatch);
    }
    if actual.this_update != expected.this_update {
        return Err(PrivateCaCrlArtifactError::ThisUpdateMismatch);
    }
    if actual.next_update != expected.next_update {
        return Err(PrivateCaCrlArtifactError::NextUpdateMismatch);
    }
    Ok(())
}
