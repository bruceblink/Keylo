//! Public PEM encoding for an already verified certificate artifact.
//!
//! The encoder accepts only [`VerifiedCertificateArtifact`], so chain, issued
//! digest, subject, SPKI, and serial checks have already completed. It copies
//! public DER into an owned PEM value and never accepts or emits private keys,
//! CSRs, database rows, or HTTP responses.

use base64::{engine::general_purpose::STANDARD, Engine};
use std::{error::Error, fmt};

use crate::private_ca_certificate_delivery::VerifiedCertificateArtifact;

/// An owned PEM representation of a verified public certificate chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificatePemArtifact {
    chain_pem: Vec<u8>,
    certificate_count: usize,
    root_sha256: String,
    leaf_sha256: String,
    leaf_serial_number: String,
}

impl VerifiedCertificatePemArtifact {
    /// Return the root-to-leaf PEM chain as owned public bytes.
    pub fn chain_pem(&self) -> &[u8] {
        &self.chain_pem
    }

    /// Return the number of encoded certificates.
    pub fn certificate_count(&self) -> usize {
        self.certificate_count
    }

    /// Return the lowercase SHA-256 digest of the verified root DER.
    pub fn root_sha256(&self) -> &str {
        &self.root_sha256
    }

    /// Return the lowercase SHA-256 digest of the verified leaf DER.
    pub fn leaf_sha256(&self) -> &str {
        &self.leaf_sha256
    }

    /// Return the serial number parsed from the verified leaf.
    pub fn leaf_serial_number(&self) -> &str {
        &self.leaf_serial_number
    }
}

/// Errors returned when a verified artifact cannot be encoded safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertificatePemEncodingError {
    EmptyChain,
    EmptyCertificate { index: usize },
}

impl fmt::Display for CertificatePemEncodingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChain => formatter.write_str("private_ca_pem_chain_empty"),
            Self::EmptyCertificate { index } => {
                write!(formatter, "private_ca_pem_certificate_empty:index={index}")
            }
        }
    }
}

impl Error for CertificatePemEncodingError {}

/// Encode an already verified public DER chain as an owned PEM artifact.
pub fn encode_verified_certificate_artifact_pem(
    artifact: &VerifiedCertificateArtifact,
) -> Result<VerifiedCertificatePemArtifact, CertificatePemEncodingError> {
    let chain = artifact.chain_der();
    if chain.is_empty() {
        return Err(CertificatePemEncodingError::EmptyChain);
    }

    let mut chain_pem = Vec::new();
    for (index, der) in chain.iter().enumerate() {
        if der.is_empty() {
            return Err(CertificatePemEncodingError::EmptyCertificate { index });
        }
        append_certificate_pem(&mut chain_pem, der);
    }

    Ok(VerifiedCertificatePemArtifact {
        chain_pem,
        certificate_count: chain.len(),
        root_sha256: artifact.metadata().root_sha256().to_owned(),
        leaf_sha256: artifact.metadata().leaf_sha256().to_owned(),
        leaf_serial_number: artifact.leaf_serial_number().to_owned(),
    })
}

pub(crate) fn append_certificate_pem(output: &mut Vec<u8>, der: &[u8]) {
    output.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    let encoded = STANDARD.encode(der);
    for chunk in encoded.as_bytes().chunks(64) {
        output.extend_from_slice(chunk);
        output.push(b'\n');
    }
    output.extend_from_slice(b"-----END CERTIFICATE-----\n");
}
