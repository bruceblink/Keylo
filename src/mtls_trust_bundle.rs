//! Fail-closed loading and validation for a PEM trust bundle.
//!
//! This module only loads one immutable bundle into a Rustls `RootCertStore`.
//! It does not watch files, query the database, or distribute trust updates.

use rustls::{
    pki_types::{pem::PemObject, CertificateDer},
    RootCertStore,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fmt, fs,
    path::{Path, PathBuf},
};

/// Metadata measured from the exact PEM bytes loaded into the root store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustBundleMetadata {
    pub certificate_count: usize,
    pub sha256: String,
}

/// Errors returned when a trust bundle cannot be loaded without guessing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrustBundleError {
    ReadFile { path: PathBuf, message: String },
    EmptyBundle,
    InvalidPem { message: String },
    NoCertificates,
    InvalidExpectedSha256 { value: String },
    Sha256Mismatch { expected: String, actual: String },
    CertificateCountMismatch { expected: usize, actual: usize },
    DuplicateCertificate { index: usize, sha256: String },
    RootStore { index: usize, message: String },
}

impl fmt::Display for TrustBundleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFile { path, message } => {
                write!(
                    formatter,
                    "unable to read trust bundle '{}': {message}",
                    path.display()
                )
            }
            Self::EmptyBundle => formatter.write_str("trust bundle is empty"),
            Self::InvalidPem { message } => {
                write!(formatter, "invalid trust bundle PEM: {message}")
            }
            Self::NoCertificates => formatter.write_str("trust bundle contains no certificates"),
            Self::InvalidExpectedSha256 { value } => {
                write!(
                    formatter,
                    "expected trust bundle SHA-256 is invalid: {value}"
                )
            }
            Self::Sha256Mismatch { expected, actual } => {
                write!(
                    formatter,
                    "trust bundle SHA-256 mismatch: expected {expected}, got {actual}"
                )
            }
            Self::CertificateCountMismatch { expected, actual } => {
                write!(
                    formatter,
                    "trust bundle certificate count mismatch: expected {expected}, got {actual}"
                )
            }
            Self::DuplicateCertificate { index, sha256 } => {
                write!(
                    formatter,
                    "trust bundle contains duplicate certificate at index {index}: {sha256}"
                )
            }
            Self::RootStore { index, message } => {
                write!(
                    formatter,
                    "trust bundle certificate {index} is not a valid root: {message}"
                )
            }
        }
    }
}

impl std::error::Error for TrustBundleError {}

/// Load one PEM bundle and return its Rustls roots plus measured metadata.
/// `expected_sha256` hashes the exact PEM bytes. `expected_count` is the number
/// of PEM certificates expected in the bundle.
pub fn load_pem_bundle(
    pem_bytes: &[u8],
    expected_sha256: Option<&str>,
    expected_count: Option<usize>,
) -> Result<(RootCertStore, TrustBundleMetadata), TrustBundleError> {
    if pem_bytes.is_empty() {
        return Err(TrustBundleError::EmptyBundle);
    }

    let actual_sha256 = hex::encode(Sha256::digest(pem_bytes));
    if let Some(expected) = expected_sha256 {
        let expected = expected.trim().to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(TrustBundleError::InvalidExpectedSha256 { value: expected });
        }
        if expected != actual_sha256 {
            return Err(TrustBundleError::Sha256Mismatch {
                expected,
                actual: actual_sha256,
            });
        }
    }

    let certificates = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TrustBundleError::InvalidPem {
            message: error.to_string(),
        })?
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect::<Vec<_>>();
    if certificates.is_empty() {
        return Err(TrustBundleError::NoCertificates);
    }
    if let Some(expected) = expected_count {
        if expected != certificates.len() {
            return Err(TrustBundleError::CertificateCountMismatch {
                expected,
                actual: certificates.len(),
            });
        }
    }

    let mut roots = RootCertStore::empty();
    let mut seen = HashSet::with_capacity(certificates.len());
    for (index, certificate) in certificates.into_iter().enumerate() {
        let certificate_sha256 = hex::encode(Sha256::digest(certificate.as_ref()));
        if !seen.insert(certificate_sha256.clone()) {
            return Err(TrustBundleError::DuplicateCertificate {
                index,
                sha256: certificate_sha256,
            });
        }
        roots
            .add(certificate)
            .map_err(|error| TrustBundleError::RootStore {
                index,
                message: error.to_string(),
            })?;
    }

    Ok((
        roots,
        TrustBundleMetadata {
            certificate_count: seen.len(),
            sha256: actual_sha256,
        },
    ))
}

/// Read and load one PEM bundle from disk. The file is read once and is not
/// watched after this function returns.
pub fn load_pem_bundle_file(
    path: &Path,
    expected_sha256: Option<&str>,
    expected_count: Option<usize>,
) -> Result<(RootCertStore, TrustBundleMetadata), TrustBundleError> {
    let pem_bytes = fs::read(path).map_err(|error| TrustBundleError::ReadFile {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    load_pem_bundle(&pem_bytes, expected_sha256, expected_count)
}
