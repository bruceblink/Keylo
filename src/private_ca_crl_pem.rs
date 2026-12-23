//! Public PEM encoding for an already verified CRL artifact.
//!
//! This boundary accepts only [`VerifiedCrlArtifact`], so DER parsing, snapshot
//! binding, issuer-name comparison, and issuer-signature verification have
//! already completed. It copies the verified public DER into an owned PEM
//! value and carries the artifact metadata forward. It never reads a key,
//! signs a CRL, accesses the database, or registers an HTTP route.

use base64::{engine::general_purpose::STANDARD, Engine};
use std::{error::Error, fmt};

use crate::private_ca_crl_artifact::{CrlArtifactMetadata, VerifiedCrlArtifact};

const PEM_BEGIN: &[u8] = b"-----BEGIN X509 CRL-----\n";
const PEM_END: &[u8] = b"-----END X509 CRL-----\n";

/// An owned public PEM representation of a verified CRL artifact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCrlPemArtifact {
    crl_pem: Vec<u8>,
    artifact_sha256: String,
    snapshot_sha256: String,
    snapshot_entry_count: usize,
    serial_numbers: Vec<String>,
    metadata: CrlArtifactMetadata,
}

impl VerifiedCrlPemArtifact {
    /// Return the encoded public X509 CRL PEM bytes.
    pub fn crl_pem(&self) -> &[u8] {
        &self.crl_pem
    }

    /// Return the encoded public X509 CRL PEM bytes.
    pub fn pem(&self) -> &[u8] {
        self.crl_pem()
    }

    /// Return the lowercase SHA-256 digest of the verified CRL DER.
    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    /// Return the lowercase SHA-256 digest of the verified CRL DER.
    pub fn der_sha256(&self) -> &str {
        self.artifact_sha256()
    }

    /// Return the T5.10 canonical revocation snapshot fingerprint.
    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }

    /// Return the number of revoked entries bound to the snapshot.
    pub fn snapshot_entry_count(&self) -> usize {
        self.snapshot_entry_count
    }

    /// Return the number of revoked entries bound to the snapshot.
    pub fn entry_count(&self) -> usize {
        self.snapshot_entry_count()
    }

    /// Return the serial metadata copied from the verified artifact.
    pub fn serial_numbers(&self) -> &[String] {
        &self.serial_numbers
    }

    /// Return the bounded issuer and update-time metadata copied from the
    /// verified artifact.
    pub fn metadata(&self) -> &CrlArtifactMetadata {
        &self.metadata
    }

    /// Return the issuer name copied from the verified artifact metadata.
    pub fn issuer(&self) -> &str {
        &self.metadata.issuer
    }
}

/// Errors returned when an artifact cannot be encoded safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrlPemEncodingError {
    EmptyDer,
}

impl fmt::Display for CrlPemEncodingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDer => formatter.write_str("private_ca_crl_pem_der_empty"),
        }
    }
}

impl Error for CrlPemEncodingError {}

/// Encode an already verified public CRL artifact as an owned PEM value.
pub fn encode_verified_crl_artifact_pem(
    artifact: &VerifiedCrlArtifact,
) -> Result<VerifiedCrlPemArtifact, CrlPemEncodingError> {
    let der = artifact.der();
    if der.is_empty() {
        return Err(CrlPemEncodingError::EmptyDer);
    }

    let mut crl_pem = Vec::with_capacity(PEM_BEGIN.len() + PEM_END.len() + der.len() * 2);
    append_crl_pem(&mut crl_pem, der);

    Ok(VerifiedCrlPemArtifact {
        crl_pem,
        artifact_sha256: artifact.artifact_sha256().to_owned(),
        snapshot_sha256: artifact.snapshot_sha256().to_owned(),
        snapshot_entry_count: artifact.snapshot_entry_count(),
        serial_numbers: artifact.serial_numbers().to_vec(),
        metadata: artifact.metadata().clone(),
    })
}

fn append_crl_pem(output: &mut Vec<u8>, der: &[u8]) {
    output.extend_from_slice(PEM_BEGIN);
    let encoded = STANDARD.encode(der);
    for chunk in encoded.as_bytes().chunks(64) {
        output.extend_from_slice(chunk);
        output.push(b'\n');
    }
    output.extend_from_slice(PEM_END);
}
