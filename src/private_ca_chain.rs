//! Metadata-only validation for a root-to-leaf X.509 certificate chain.
//!
//! This boundary accepts already encoded public certificates only. It parses
//! each certificate, checks the certificate profile and validity invariants,
//! verifies the root self-signature and every child signature, and returns
//! only the chain length and root/leaf SHA-256 digests. It does not generate a
//! certificate, read or retain a private key, call a signer/KMS/HSM, update a
//! trust store, or access the database.

use std::{collections::HashSet, error::Error, fmt};

use sha2::{Digest, Sha256};
use x509_parser::{
    asn1_rs::{Any, Tag},
    oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
        OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA,
        OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_X509_EXT_BASIC_CONSTRAINTS,
    },
    prelude::{ASN1Time, FromDer, ParsedExtension, X509Certificate},
};

/// Maximum DER size accepted for one certificate.
pub const MAX_CERTIFICATE_DER_LENGTH: usize = 64 * 1024;
/// Minimum chain length: root, one intermediate, and leaf.
pub const MIN_CERTIFICATE_CHAIN_LENGTH: usize = 3;
/// Maximum number of certificates accepted in one chain. This slice verifies
/// exactly one root, one intermediate, and one leaf.
pub const MAX_CERTIFICATE_CHAIN_LENGTH: usize = 3;
/// Maximum combined DER size accepted for one chain. This is lower than the
/// per-certificate maximum so the aggregate bound is independently enforced.
pub const MAX_CHAIN_DER_LENGTH: usize = 128 * 1024;

/// Metadata retained after a chain passes all validation checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificateChain {
    /// Number of certificates in the validated chain.
    pub length: usize,
    /// Lowercase SHA-256 of the complete root DER certificate.
    pub root_sha256: String,
    /// Lowercase SHA-256 of the complete leaf DER certificate.
    pub leaf_sha256: String,
}

impl VerifiedCertificateChain {
    pub fn length(&self) -> usize {
        self.length
    }

    pub fn root_sha256(&self) -> &str {
        &self.root_sha256
    }

    pub fn leaf_sha256(&self) -> &str {
        &self.leaf_sha256
    }
}

/// Errors returned when a DER certificate chain fails closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertificateChainError {
    EmptyChain,
    ChainTooShort,
    ChainTooLong,
    ChainInputTooLarge,
    EmptyCertificate,
    CertificateTooLarge,
    Parse,
    TrailingBytes,
    DuplicateCertificate,
    DuplicateExtension,
    UnsupportedCriticalExtension,
    UnsupportedSignatureAlgorithm,
    SignatureAlgorithmMismatch,
    RootNotCa,
    IssuerNotCa,
    LeafIsCa,
    MissingBasicConstraints,
    InvalidBasicConstraints,
    InvalidKeyUsage,
    InvalidValidity,
    NotYetValid,
    Expired,
    ValidityNotContained,
    IssuerMismatch,
    RootSignature,
    Signature,
}

impl fmt::Display for CertificateChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyChain => "private_ca_chain_empty",
            Self::ChainTooShort => "private_ca_chain_too_short",
            Self::ChainTooLong => "private_ca_chain_too_long",
            Self::ChainInputTooLarge => "private_ca_chain_input_too_large",
            Self::EmptyCertificate => "private_ca_chain_empty_certificate",
            Self::CertificateTooLarge => "private_ca_chain_certificate_too_large",
            Self::Parse => "private_ca_chain_parse",
            Self::TrailingBytes => "private_ca_chain_trailing_bytes",
            Self::DuplicateCertificate => "private_ca_chain_duplicate_certificate",
            Self::DuplicateExtension => "private_ca_chain_duplicate_extension",
            Self::UnsupportedCriticalExtension => "private_ca_chain_unsupported_critical_extension",
            Self::UnsupportedSignatureAlgorithm => {
                "private_ca_chain_signature_algorithm_unsupported"
            }
            Self::SignatureAlgorithmMismatch => "private_ca_chain_signature_algorithm_mismatch",
            Self::RootNotCa => "private_ca_chain_root_not_ca",
            Self::IssuerNotCa => "private_ca_chain_issuer_not_ca",
            Self::LeafIsCa => "private_ca_chain_leaf_is_ca",
            Self::MissingBasicConstraints => "private_ca_chain_basic_constraints_missing",
            Self::InvalidBasicConstraints => "private_ca_chain_basic_constraints_invalid",
            Self::InvalidKeyUsage => "private_ca_chain_key_usage_invalid",
            Self::InvalidValidity => "private_ca_chain_validity_invalid",
            Self::NotYetValid => "private_ca_chain_not_yet_valid",
            Self::Expired => "private_ca_chain_expired",
            Self::ValidityNotContained => "private_ca_chain_validity_not_contained",
            Self::IssuerMismatch => "private_ca_chain_issuer_mismatch",
            Self::RootSignature => "private_ca_chain_root_signature_invalid",
            Self::Signature => "private_ca_chain_signature_invalid",
        };
        formatter.write_str(message)
    }
}

impl Error for CertificateChainError {}

/// Verify a root-to-leaf chain against the current UTC time.
pub fn verify_certificate_chain(
    chain: &[&[u8]],
) -> Result<VerifiedCertificateChain, CertificateChainError> {
    verify_certificate_chain_at(chain, ASN1Time::now())
}

/// Verify a root-to-leaf chain against a caller-supplied ASN.1 time.
///
/// The supplied time makes expiry and not-yet-valid checks deterministic for
/// callers and tests. The chain order is root first and leaf last.
pub fn verify_certificate_chain_at(
    chain: &[&[u8]],
    at: ASN1Time,
) -> Result<VerifiedCertificateChain, CertificateChainError> {
    validate_chain_input_size(chain)?;

    let mut digests = HashSet::with_capacity(chain.len());
    let mut certificates = Vec::with_capacity(chain.len());
    for der in chain {
        let digest = Sha256::digest(der);
        if !digests.insert(digest.to_vec()) {
            return Err(CertificateChainError::DuplicateCertificate);
        }
        certificates.push(parse_certificate(der)?);
    }

    for (index, certificate) in certificates.iter().enumerate() {
        validate_extension_duplicates(certificate)?;
        validate_signature_algorithm(certificate)?;
        validate_basic_constraints(certificate, index, certificates.len())?;
        validate_key_usage(certificate, index, certificates.len())?;
        validate_critical_extensions(certificate)?;
        validate_validity(certificate, at)?;
    }

    for pair in certificates.windows(2) {
        let parent = &pair[0];
        let child = &pair[1];
        if child.issuer().as_raw() != parent.subject().as_raw() {
            return Err(CertificateChainError::IssuerMismatch);
        }
        if parent.validity.not_before > child.validity.not_before
            || parent.validity.not_after < child.validity.not_after
        {
            return Err(CertificateChainError::ValidityNotContained);
        }
    }

    let root = certificates
        .first()
        .expect("chain length was checked before parsing");
    if root.issuer().as_raw() != root.subject().as_raw() {
        return Err(CertificateChainError::IssuerMismatch);
    }
    root.verify_signature(None)
        .map_err(|_| CertificateChainError::RootSignature)?;

    for pair in certificates.windows(2) {
        pair[1]
            .verify_signature(Some(pair[0].public_key()))
            .map_err(|_| CertificateChainError::Signature)?;
    }

    let root_der = chain
        .first()
        .expect("chain length was checked before parsing");
    let leaf_der = chain
        .last()
        .expect("chain length was checked before parsing");
    Ok(VerifiedCertificateChain {
        length: chain.len(),
        root_sha256: digest_hex(root_der),
        leaf_sha256: digest_hex(leaf_der),
    })
}

fn validate_chain_input_size(chain: &[&[u8]]) -> Result<(), CertificateChainError> {
    if chain.is_empty() {
        return Err(CertificateChainError::EmptyChain);
    }
    if chain.len() < MIN_CERTIFICATE_CHAIN_LENGTH {
        return Err(CertificateChainError::ChainTooShort);
    }
    if chain.len() > MAX_CERTIFICATE_CHAIN_LENGTH {
        return Err(CertificateChainError::ChainTooLong);
    }

    let mut total = 0_usize;
    for der in chain {
        if der.is_empty() {
            return Err(CertificateChainError::EmptyCertificate);
        }
        if der.len() > MAX_CERTIFICATE_DER_LENGTH {
            return Err(CertificateChainError::CertificateTooLarge);
        }
        total = total
            .checked_add(der.len())
            .ok_or(CertificateChainError::ChainInputTooLarge)?;
    }
    if total > MAX_CHAIN_DER_LENGTH {
        return Err(CertificateChainError::ChainInputTooLarge);
    }
    Ok(())
}

fn parse_certificate<'a>(der: &'a [u8]) -> Result<X509Certificate<'a>, CertificateChainError> {
    let (remaining, certificate) =
        X509Certificate::from_der(der).map_err(|_| CertificateChainError::Parse)?;
    if !remaining.is_empty() {
        return Err(CertificateChainError::TrailingBytes);
    }
    Ok(certificate)
}

fn validate_signature_algorithm(
    certificate: &X509Certificate<'_>,
) -> Result<(), CertificateChainError> {
    if certificate.tbs_certificate.signature != certificate.signature_algorithm {
        return Err(CertificateChainError::SignatureAlgorithmMismatch);
    }

    let algorithm = &certificate.signature_algorithm;
    let public_key_algorithm = &certificate.public_key().algorithm;
    let allowed = if algorithm.algorithm == OID_PKCS1_SHA256WITHRSA
        || algorithm.algorithm == OID_PKCS1_SHA384WITHRSA
        || algorithm.algorithm == OID_PKCS1_SHA512WITHRSA
    {
        public_key_algorithm.algorithm == OID_PKCS1_RSAENCRYPTION
            && has_null_parameters(&public_key_algorithm.parameters)
            && has_null_parameters(&algorithm.parameters)
    } else if algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA256 {
        public_key_algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
            && ec_curve_is(public_key_algorithm, OID_EC_P256)
            && algorithm.parameters.is_none()
    } else if algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA384 {
        public_key_algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
            && ec_curve_is(public_key_algorithm, OID_NIST_EC_P384)
            && algorithm.parameters.is_none()
    } else {
        false
    };
    if allowed {
        Ok(())
    } else {
        Err(CertificateChainError::UnsupportedSignatureAlgorithm)
    }
}

fn ec_curve_is(
    public_key_algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>,
    expected_curve: x509_parser::oid_registry::Oid<'_>,
) -> bool {
    public_key_algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .is_some_and(|curve| curve == expected_curve)
}

fn has_null_parameters(parameters: &Option<Any<'_>>) -> bool {
    parameters
        .as_ref()
        .is_some_and(|value| value.header.tag() == Tag::Null && value.data.is_empty())
}

fn validate_basic_constraints(
    certificate: &X509Certificate<'_>,
    index: usize,
    chain_length: usize,
) -> Result<(), CertificateChainError> {
    let extension = certificate
        .basic_constraints()
        .map_err(|_| CertificateChainError::InvalidBasicConstraints)?;
    let Some(extension) = extension else {
        let has_malformed_extension = certificate
            .extensions()
            .iter()
            .any(|item| item.oid == OID_X509_EXT_BASIC_CONSTRAINTS);
        return Err(if has_malformed_extension {
            CertificateChainError::InvalidBasicConstraints
        } else {
            CertificateChainError::MissingBasicConstraints
        });
    };

    let is_leaf = index + 1 == chain_length;
    if !is_leaf && !extension.critical {
        return Err(CertificateChainError::InvalidBasicConstraints);
    }
    if is_leaf {
        if extension.value.ca {
            return Err(CertificateChainError::LeafIsCa);
        }
        if extension.value.path_len_constraint.is_some() {
            return Err(CertificateChainError::InvalidBasicConstraints);
        }
    } else if index == 0 {
        if !extension.value.ca {
            return Err(CertificateChainError::RootNotCa);
        }
        if extension.value.path_len_constraint == Some(0) {
            return Err(CertificateChainError::InvalidBasicConstraints);
        }
    } else if !extension.value.ca {
        return Err(CertificateChainError::IssuerNotCa);
    }
    Ok(())
}

fn validate_extension_duplicates(
    certificate: &X509Certificate<'_>,
) -> Result<(), CertificateChainError> {
    certificate
        .tbs_certificate
        .extensions_map()
        .map_err(|_| CertificateChainError::DuplicateExtension)?;
    Ok(())
}

fn validate_critical_extensions(
    certificate: &X509Certificate<'_>,
) -> Result<(), CertificateChainError> {
    for extension in certificate.extensions() {
        if !extension.critical {
            continue;
        }
        let parsed = extension.parsed_extension();
        if !matches!(
            parsed,
            ParsedExtension::BasicConstraints(_) | ParsedExtension::KeyUsage(_)
        ) {
            return Err(CertificateChainError::UnsupportedCriticalExtension);
        }
    }
    Ok(())
}

fn validate_key_usage(
    certificate: &X509Certificate<'_>,
    index: usize,
    chain_length: usize,
) -> Result<(), CertificateChainError> {
    let Some(key_usage) = certificate
        .key_usage()
        .map_err(|_| CertificateChainError::InvalidKeyUsage)?
    else {
        return Ok(());
    };
    let is_leaf = index + 1 == chain_length;
    if is_leaf == key_usage.value.key_cert_sign() {
        return Err(CertificateChainError::InvalidKeyUsage);
    }
    Ok(())
}

fn validate_validity(
    certificate: &X509Certificate<'_>,
    at: ASN1Time,
) -> Result<(), CertificateChainError> {
    let validity = &certificate.validity;
    if validity.not_before > validity.not_after {
        return Err(CertificateChainError::InvalidValidity);
    }
    if at < validity.not_before {
        return Err(CertificateChainError::NotYetValid);
    }
    if at > validity.not_after {
        return Err(CertificateChainError::Expired);
    }
    Ok(())
}

fn digest_hex(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}
