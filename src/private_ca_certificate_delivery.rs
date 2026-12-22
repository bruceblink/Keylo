//! Fail-closed certificate chain validation before certificate delivery.
//!
//! This module binds an already validated root-to-leaf DER chain to the
//! `certificate_sha256` metadata recorded for an issued certificate. It
//! returns owned chain metadata and, through the artifact API, an owned copy
//! of the already validated public DER chain. It does not generate PEM, read
//! private keys, call a signer, access the database, or update a trust store.

use std::{error::Error, fmt};

use rustls::{pki_types::CertificateDer, RootCertStore};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

use crate::{
    private_ca_chain::{
        verify_certificate_chain_at, CertificateChainError, VerifiedCertificateChain,
    },
    private_ca_csr::VerifiedCertificateRequest,
};

/// Chain metadata that is safe to pass to a delivery boundary after the
/// leaf digest matches the issued-certificate record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificateDelivery {
    chain: VerifiedCertificateChain,
}

impl VerifiedCertificateDelivery {
    /// Return the number of certificates in the validated chain.
    pub fn length(&self) -> usize {
        self.chain.length()
    }

    /// Return the lowercase SHA-256 digest of the root DER certificate.
    pub fn root_sha256(&self) -> &str {
        self.chain.root_sha256()
    }

    /// Return the lowercase SHA-256 digest of the leaf DER certificate.
    pub fn leaf_sha256(&self) -> &str {
        self.chain.leaf_sha256()
    }
}

/// An in-memory public certificate chain that passed delivery validation.
///
/// The DER values are copied from the caller after chain, issued-digest, CSR
/// subject, and CSR SPKI checks succeed. The artifact owns only public
/// certificate bytes; it contains no private key and is not persisted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificateArtifact {
    chain: Vec<Vec<u8>>,
    metadata: VerifiedCertificateDelivery,
    leaf_serial_number: String,
    leaf_subject: String,
    leaf_public_key_sha256: String,
}

impl VerifiedCertificateArtifact {
    /// Return the owned root DER that can be used as a trust anchor.
    pub fn root_der(&self) -> &[u8] {
        self.chain
            .first()
            .map(Vec::as_slice)
            .expect("verified artifact must contain a root certificate")
    }

    /// Return the owned root-to-leaf DER chain.
    pub fn chain_der(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// Return the metadata produced by the delivery validation boundary.
    pub fn metadata(&self) -> &VerifiedCertificateDelivery {
        &self.metadata
    }

    /// Return the serial number parsed from the validated leaf certificate.
    pub fn leaf_serial_number(&self) -> &str {
        &self.leaf_serial_number
    }

    /// Return the subject parsed from the validated leaf certificate.
    pub fn leaf_subject(&self) -> &str {
        &self.leaf_subject
    }

    /// Return the SPKI SHA-256 parsed from the validated leaf certificate.
    pub fn leaf_public_key_sha256(&self) -> &str {
        &self.leaf_public_key_sha256
    }

    /// Build an in-memory Rustls trust store containing only the validated root.
    ///
    /// Intermediate and leaf certificates remain delivery artifacts. They are
    /// not trust anchors and are intentionally excluded from this store.
    pub fn build_root_store(&self) -> Result<RootCertStore, CertificateDeliveryError> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.root_der().to_vec()))
            .map_err(|_| CertificateDeliveryError::RootStore)?;
        Ok(roots)
    }
}

/// Errors returned when a certificate chain cannot be bound to issued
/// metadata without guessing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertificateDeliveryError {
    InvalidExpectedLeafDigest,
    InvalidRequestPublicKeyDigest,
    LeafDigestMismatch,
    LeafParse,
    LeafSubjectMismatch,
    LeafPublicKeyDigestMismatch,
    RootStore,
    Chain(CertificateChainError),
}

impl fmt::Display for CertificateDeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidExpectedLeafDigest => {
                formatter.write_str("private_ca_delivery_expected_leaf_digest_invalid")
            }
            Self::InvalidRequestPublicKeyDigest => {
                formatter.write_str("private_ca_delivery_request_public_key_digest_invalid")
            }
            Self::LeafDigestMismatch => {
                formatter.write_str("private_ca_delivery_leaf_digest_mismatch")
            }
            Self::LeafParse => formatter.write_str("private_ca_delivery_leaf_parse"),
            Self::LeafSubjectMismatch => {
                formatter.write_str("private_ca_delivery_leaf_subject_mismatch")
            }
            Self::LeafPublicKeyDigestMismatch => {
                formatter.write_str("private_ca_delivery_leaf_public_key_digest_mismatch")
            }
            Self::RootStore => formatter.write_str("private_ca_delivery_root_store_invalid"),
            Self::Chain(error) => write!(formatter, "private_ca_delivery_chain:{error}"),
        }
    }
}

impl Error for CertificateDeliveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Chain(error) => Some(error),
            Self::InvalidExpectedLeafDigest
            | Self::InvalidRequestPublicKeyDigest
            | Self::LeafDigestMismatch
            | Self::LeafParse
            | Self::LeafSubjectMismatch
            | Self::LeafPublicKeyDigestMismatch
            | Self::RootStore => None,
        }
    }
}

/// Validate a root-to-leaf chain against the current UTC time and bind its
/// leaf DER digest to the issued-certificate metadata.
pub fn verify_certificate_delivery(
    chain: &[&[u8]],
    expected_leaf_sha256: &str,
) -> Result<VerifiedCertificateDelivery, CertificateDeliveryError> {
    verify_certificate_delivery_at(chain, expected_leaf_sha256, ASN1Time::now())
}

/// Validate a root-to-leaf chain at a deterministic time and bind its leaf DER
/// digest to the issued-certificate metadata.
pub fn verify_certificate_delivery_at(
    chain: &[&[u8]],
    expected_leaf_sha256: &str,
    at: ASN1Time,
) -> Result<VerifiedCertificateDelivery, CertificateDeliveryError> {
    let expected_leaf_sha256 = normalize_digest(expected_leaf_sha256)?;
    let verified =
        verify_certificate_chain_at(chain, at).map_err(CertificateDeliveryError::Chain)?;
    if verified.leaf_sha256() != expected_leaf_sha256 {
        return Err(CertificateDeliveryError::LeafDigestMismatch);
    }
    Ok(VerifiedCertificateDelivery { chain: verified })
}

/// Validate a chain and issued digest, then bind the leaf subject and SPKI to
/// an already verified CSR request. The request metadata is compared exactly;
/// no CSR or certificate bytes are retained after this function returns.
pub fn verify_certificate_delivery_for_request_at(
    chain: &[&[u8]],
    expected_leaf_sha256: &str,
    verified_request: &VerifiedCertificateRequest,
    at: ASN1Time,
) -> Result<VerifiedCertificateDelivery, CertificateDeliveryError> {
    let verified = verify_certificate_delivery_at(chain, expected_leaf_sha256, at)?;
    let expected_public_key_sha256 =
        normalize_request_digest(verified_request.public_key_sha256())?;
    let leaf_der = chain.last().ok_or(CertificateDeliveryError::LeafParse)?;
    let (remaining, leaf) =
        X509Certificate::from_der(leaf_der).map_err(|_| CertificateDeliveryError::LeafParse)?;
    if !remaining.is_empty() {
        return Err(CertificateDeliveryError::LeafParse);
    }
    if leaf.subject().to_string() != verified_request.subject() {
        return Err(CertificateDeliveryError::LeafSubjectMismatch);
    }
    let leaf_public_key_sha256 = hex::encode(Sha256::digest(leaf.public_key().raw));
    if leaf_public_key_sha256 != expected_public_key_sha256 {
        return Err(CertificateDeliveryError::LeafPublicKeyDigestMismatch);
    }
    Ok(verified)
}

/// Validate a public chain and return an owned in-memory DER artifact.
///
/// This function applies the same issued digest, leaf subject, and SPKI
/// binding checks as [`verify_certificate_delivery_for_request_at`] before it
/// copies the public DER values. It does not persist or publish the artifact.
pub fn verify_certificate_delivery_artifact_at(
    chain: &[&[u8]],
    expected_leaf_sha256: &str,
    verified_request: &VerifiedCertificateRequest,
    at: ASN1Time,
) -> Result<VerifiedCertificateArtifact, CertificateDeliveryError> {
    let metadata = verify_certificate_delivery_for_request_at(
        chain,
        expected_leaf_sha256,
        verified_request,
        at,
    )?;
    let leaf_der = chain.last().ok_or(CertificateDeliveryError::LeafParse)?;
    let (remaining, leaf) =
        X509Certificate::from_der(leaf_der).map_err(|_| CertificateDeliveryError::LeafParse)?;
    if !remaining.is_empty() {
        return Err(CertificateDeliveryError::LeafParse);
    }
    Ok(VerifiedCertificateArtifact {
        chain: chain.iter().map(|der| (*der).to_vec()).collect(),
        metadata,
        leaf_serial_number: leaf.tbs_certificate.raw_serial_as_string(),
        leaf_subject: leaf.subject().to_string(),
        leaf_public_key_sha256: hex::encode(Sha256::digest(leaf.public_key().raw)),
    })
}

fn normalize_digest(value: &str) -> Result<String, CertificateDeliveryError> {
    let value = value.trim();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CertificateDeliveryError::InvalidExpectedLeafDigest);
    }
    Ok(value.to_ascii_lowercase())
}

fn normalize_request_digest(value: &str) -> Result<String, CertificateDeliveryError> {
    let value = value.trim();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CertificateDeliveryError::InvalidRequestPublicKeyDigest);
    }
    Ok(value.to_ascii_lowercase())
}
