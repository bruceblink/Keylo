//! Metadata-only PKCS#10 CSR verification for the private CA boundary.
//!
//! A CSR proves that the requester controls the private key corresponding to
//! the public key in the request. This module parses one DER-encoded CSR,
//! checks that the outer parser has no trailing bytes, verifies its signature
//! with the embedded public key, and returns only stable metadata. It does not
//! keep the CSR bytes, generate a certificate, read a private key, or call a
//! signer/KMS/HSM.
//!
//! The public-key digest is SHA-256 over the complete DER SubjectPublicKeyInfo
//! (SPKI) structure. The request digest is SHA-256 over the complete CSR DER.
//! SAN, EKU, and other CSR extensions are intentionally not authorization
//! inputs; the server's certificate profile policy must decide those values.

use std::{error::Error, fmt};

use sha2::{Digest, Sha256};
use x509_parser::{
    asn1_rs::{Any, Tag},
    oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
        OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA,
        OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384,
    },
    prelude::{
        FromDer, ParsedCriAttribute, ParsedExtension, X509CertificationRequest, X509Version,
    },
    public_key::PublicKey,
};

/// Maximum DER request size accepted by this metadata-only boundary.
pub const MAX_CSR_DER_LENGTH: usize = 64 * 1024;

pub use crate::private_ca_csr_extensions::{
    extract_csr_extensions, parse_and_verify_csr_with_extensions,
    verify_csr_and_extract_extensions, verify_csr_with_extensions, CsrRequestedExtension,
    CsrRequestedExtensions, VerifiedCsrBasicConstraints, VerifiedCsrExtensions,
};

/// Metadata retained after a CSR has passed parsing and proof-of-possession
/// verification. No DER, PEM, or private-key material is stored here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificateRequest {
    /// The CSR subject rendered by the X.509 parser (for example, `CN=...`).
    pub subject: String,
    /// Lowercase SHA-256 of the DER SubjectPublicKeyInfo in the CSR.
    pub public_key_sha256: String,
    /// Lowercase SHA-256 of the complete DER CSR.
    pub request_sha256: String,
}

impl VerifiedCertificateRequest {
    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn public_key_sha256(&self) -> &str {
        &self.public_key_sha256
    }

    pub fn request_sha256(&self) -> &str {
        &self.request_sha256
    }

    /// Bind this verified request to a server-side expected public-key digest.
    ///
    /// The expected value is normalized as a lowercase 64-character
    /// hexadecimal SHA-256 digest. A malformed value fails closed as a digest
    /// mismatch and does not alter the verified metadata.
    pub fn verify_expected_public_key_sha256(&self, expected: &str) -> Result<(), CsrError> {
        let expected = normalize_digest(expected).ok_or(CsrError::DigestMismatch)?;
        if expected == self.public_key_sha256 {
            Ok(())
        } else {
            Err(CsrError::DigestMismatch)
        }
    }

    /// Alias for callers that use the shorter digest terminology.
    pub fn verify_expected_public_key_digest(&self, expected: &str) -> Result<(), CsrError> {
        self.verify_expected_public_key_sha256(expected)
    }
}

/// Errors returned while parsing or verifying a DER PKCS#10 CSR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CsrError {
    /// The input slice is empty.
    EmptyInput,
    /// The input exceeds [`MAX_CSR_DER_LENGTH`].
    InputTooLarge,
    /// The input is not a valid CSR DER structure.
    Parse,
    /// The DER parser consumed one CSR but bytes remained after it.
    TrailingBytes,
    /// The CSR uses a version other than PKCS#10 v1.
    UnsupportedVersion,
    /// The CSR contains an unsupported, duplicate, or malformed attribute.
    InvalidAttributes,
    /// The CSR uses an unsupported public-key or signature algorithm.
    UnsupportedAlgorithm,
    /// The CSR public-key parameters do not satisfy the accepted profile.
    UnsupportedKey,
    /// The CSR signature did not verify with the embedded public key.
    Signature,
    /// The expected public-key digest did not match the verified request.
    DigestMismatch,
}

/// Backward-compatible descriptive alias for the CSR error type.
pub type CertificateRequestError = CsrError;

impl fmt::Display for CsrError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyInput => "private_ca_csr_empty_input",
            Self::InputTooLarge => "private_ca_csr_input_too_large",
            Self::Parse => "private_ca_csr_parse",
            Self::TrailingBytes => "private_ca_csr_trailing_bytes",
            Self::UnsupportedVersion => "private_ca_csr_version_unsupported",
            Self::InvalidAttributes => "private_ca_csr_attributes_invalid",
            Self::UnsupportedAlgorithm => "private_ca_csr_algorithm_unsupported",
            Self::UnsupportedKey => "private_ca_csr_key_unsupported",
            Self::Signature => "private_ca_csr_signature_invalid",
            Self::DigestMismatch => "private_ca_csr_public_key_digest_mismatch",
        };
        formatter.write_str(message)
    }
}

impl Error for CsrError {}

/// Parse and verify one complete DER PKCS#10 CSR.
pub fn verify_csr(der: &[u8]) -> Result<VerifiedCertificateRequest, CsrError> {
    let csr = parse_complete_csr(der)?;
    validate_csr_structure(&csr)?;
    verify_parsed_csr(&csr, der)
}

/// Descriptive alias for [`verify_csr`].
pub fn parse_and_verify_csr(der: &[u8]) -> Result<VerifiedCertificateRequest, CsrError> {
    verify_csr(der)
}

/// Parse and verify a CSR, then bind its public key to an expected SHA-256
/// digest held by the server-side enrollment state.
pub fn verify_csr_with_expected_public_key_sha256(
    der: &[u8],
    expected: &str,
) -> Result<VerifiedCertificateRequest, CsrError> {
    let verified = verify_csr(der)?;
    verified.verify_expected_public_key_sha256(expected)?;
    Ok(verified)
}

/// Descriptive alias for
/// [`verify_csr_with_expected_public_key_sha256`].
pub fn parse_and_verify_csr_with_expected_public_key_sha256(
    der: &[u8],
    expected: &str,
) -> Result<VerifiedCertificateRequest, CsrError> {
    verify_csr_with_expected_public_key_sha256(der, expected)
}

fn parse_complete_csr(der: &[u8]) -> Result<X509CertificationRequest<'_>, CsrError> {
    if der.is_empty() {
        return Err(CsrError::EmptyInput);
    }
    if der.len() > MAX_CSR_DER_LENGTH {
        return Err(CsrError::InputTooLarge);
    }

    let (remaining, csr) = X509CertificationRequest::from_der(der).map_err(|_| CsrError::Parse)?;
    if !remaining.is_empty() {
        return Err(CsrError::TrailingBytes);
    }
    Ok(csr)
}

fn verify_parsed_csr(
    csr: &X509CertificationRequest<'_>,
    der: &[u8],
) -> Result<VerifiedCertificateRequest, CsrError> {
    csr.verify_signature().map_err(|_| CsrError::Signature)?;

    let public_key_sha256 = digest_hex(csr.certification_request_info.subject_pki.raw);
    let request_sha256 = digest_hex(der);
    Ok(VerifiedCertificateRequest {
        subject: csr.certification_request_info.subject.to_string(),
        public_key_sha256,
        request_sha256,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcceptedPublicKey {
    Rsa,
    EcP256,
    EcP384,
}

fn validate_csr_structure(csr: &X509CertificationRequest<'_>) -> Result<(), CsrError> {
    if csr.certification_request_info.version != X509Version(0) {
        return Err(CsrError::UnsupportedVersion);
    }

    let key = validate_public_key(csr)?;
    validate_attributes(csr)?;
    validate_signature_algorithm(csr, key)
}

fn validate_public_key(csr: &X509CertificationRequest<'_>) -> Result<AcceptedPublicKey, CsrError> {
    let spki = &csr.certification_request_info.subject_pki;
    if spki.algorithm.algorithm == OID_PKCS1_RSAENCRYPTION {
        if !has_null_parameters(&spki.algorithm.parameters) {
            return Err(CsrError::UnsupportedAlgorithm);
        }
        let PublicKey::RSA(rsa) = spki.parsed().map_err(|_| CsrError::UnsupportedKey)? else {
            return Err(CsrError::UnsupportedKey);
        };
        let key_bits = rsa.key_size();
        let exponent = rsa.try_exponent().map_err(|_| CsrError::UnsupportedKey)?;
        if !(2048..=8192).contains(&key_bits) || exponent < 3 || exponent % 2 == 0 {
            return Err(CsrError::UnsupportedKey);
        }
        return Ok(AcceptedPublicKey::Rsa);
    }

    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return Err(CsrError::UnsupportedAlgorithm);
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .ok_or(CsrError::UnsupportedAlgorithm)?;
    let public_key = spki.parsed().map_err(|_| CsrError::UnsupportedKey)?;
    let PublicKey::EC(point) = public_key else {
        return Err(CsrError::UnsupportedKey);
    };
    match (curve, point.key_size()) {
        (curve, 256) if curve == OID_EC_P256 => Ok(AcceptedPublicKey::EcP256),
        (curve, 384) if curve == OID_NIST_EC_P384 => Ok(AcceptedPublicKey::EcP384),
        _ => Err(CsrError::UnsupportedKey),
    }
}

fn validate_signature_algorithm(
    csr: &X509CertificationRequest<'_>,
    key: AcceptedPublicKey,
) -> Result<(), CsrError> {
    let algorithm = &csr.signature_algorithm;
    if matches!(key, AcceptedPublicKey::Rsa)
        && (algorithm.algorithm == OID_PKCS1_SHA256WITHRSA
            || algorithm.algorithm == OID_PKCS1_SHA384WITHRSA
            || algorithm.algorithm == OID_PKCS1_SHA512WITHRSA)
    {
        if has_null_parameters(&algorithm.parameters) {
            return Ok(());
        }
        return Err(CsrError::UnsupportedAlgorithm);
    }

    if matches!(key, AcceptedPublicKey::EcP256)
        && algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA256
        && algorithm.parameters.is_none()
    {
        return Ok(());
    }
    if matches!(key, AcceptedPublicKey::EcP384)
        && algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA384
        && algorithm.parameters.is_none()
    {
        return Ok(());
    }
    Err(CsrError::UnsupportedAlgorithm)
}

fn has_null_parameters(parameters: &Option<Any<'_>>) -> bool {
    parameters
        .as_ref()
        .is_some_and(|parameter| parameter.tag() == Tag::Null && parameter.data.is_empty())
}

fn validate_attributes(csr: &X509CertificationRequest<'_>) -> Result<(), CsrError> {
    csr.certification_request_info
        .attributes_map()
        .map_err(|_| CsrError::InvalidAttributes)?;

    let mut extension_request_seen = false;
    let mut extension_oids = Vec::new();
    for attribute in csr.certification_request_info.iter_attributes() {
        let ParsedCriAttribute::ExtensionRequest(request) = attribute.parsed_attribute() else {
            return Err(CsrError::InvalidAttributes);
        };
        if extension_request_seen {
            return Err(CsrError::InvalidAttributes);
        }
        extension_request_seen = true;
        for extension in &request.extensions {
            if extension_oids.iter().any(|oid| oid == &extension.oid) {
                return Err(CsrError::InvalidAttributes);
            }
            extension_oids.push(extension.oid.clone());
            if matches!(
                extension.parsed_extension(),
                ParsedExtension::UnsupportedExtension { .. }
                    | ParsedExtension::ParseError { .. }
                    | ParsedExtension::Unparsed
            ) {
                return Err(CsrError::InvalidAttributes);
            }
        }
    }
    Ok(())
}

fn digest_hex(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}

fn normalize_digest(value: &str) -> Option<String> {
    let value = value.trim();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_is_rejected_before_parser() {
        assert_eq!(verify_csr(&[]), Err(CsrError::EmptyInput));
    }

    #[test]
    fn malformed_input_is_a_parse_error() {
        assert_eq!(verify_csr(&[0x30, 0x00]), Err(CsrError::Parse));
    }

    #[test]
    fn digest_normalization_requires_a_sha256_hex_value() {
        let digest = "AB".repeat(32);
        assert_eq!(normalize_digest(&digest), Some("ab".repeat(32)));
        assert!(normalize_digest("abc").is_none());
        assert!(normalize_digest(&"gg".repeat(32)).is_none());
    }
}
