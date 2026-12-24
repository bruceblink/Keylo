//! Fail-closed certificate chain validation before certificate delivery.
//!
//! This module binds an already validated root-to-leaf DER chain to the
//! `certificate_sha256` metadata recorded for an issued certificate. It
//! returns owned chain metadata and, through the artifact API, an owned copy
//! of the already validated public DER chain. It does not generate PEM, read
//! private keys, call a signer, access the database, or update a trust store.

use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use chrono::{DateTime, NaiveDateTime, Utc};
use rustls::{pki_types::CertificateDer, RootCertStore};
use sha2::{Digest, Sha256};
use x509_parser::{
    extensions::GeneralName,
    prelude::{ASN1Time, FromDer, X509Certificate},
};

use crate::{
    private_ca_chain::{
        verify_certificate_chain_at, CertificateChainError, VerifiedCertificateChain,
    },
    private_ca_csr::{CsrRequestedExtensions, VerifiedCertificateRequest},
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
    leaf_not_before: NaiveDateTime,
    leaf_not_after: NaiveDateTime,
    extensions_bound: bool,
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

    /// Return the validated leaf `not_before` timestamp in UTC.
    pub fn leaf_not_before(&self) -> NaiveDateTime {
        self.leaf_not_before
    }

    /// Return the validated leaf `not_after` timestamp in UTC.
    pub fn leaf_not_after(&self) -> NaiveDateTime {
        self.leaf_not_after
    }

    /// Return whether the artifact passed the CSR extension binding boundary.
    ///
    /// The marker is private and can only be set by the extension-aware
    /// verifier in this module. Callers cannot construct a trusted marker from
    /// an unverified DER chain.
    pub fn has_verified_extensions(&self) -> bool {
        self.extensions_bound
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
    LeafSerialMismatch,
    LeafValidityMismatch,
    LeafPublicKeyDigestMismatch,
    LeafExtensionParse,
    LeafExtensionMismatch(&'static str),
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
            Self::LeafSerialMismatch => {
                formatter.write_str("private_ca_delivery_leaf_serial_mismatch")
            }
            Self::LeafValidityMismatch => {
                formatter.write_str("private_ca_delivery_leaf_validity_mismatch")
            }
            Self::LeafPublicKeyDigestMismatch => {
                formatter.write_str("private_ca_delivery_leaf_public_key_digest_mismatch")
            }
            Self::LeafExtensionParse => {
                formatter.write_str("private_ca_delivery_leaf_extension_parse")
            }
            Self::LeafExtensionMismatch(field) => {
                write!(
                    formatter,
                    "private_ca_delivery_leaf_extension_mismatch:{field}"
                )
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
            | Self::LeafSerialMismatch
            | Self::LeafValidityMismatch
            | Self::LeafPublicKeyDigestMismatch
            | Self::LeafExtensionParse
            | Self::LeafExtensionMismatch(_)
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
    let leaf_not_before = as_utc_naive_datetime(leaf.validity.not_before.timestamp())?;
    let leaf_not_after = as_utc_naive_datetime(leaf.validity.not_after.timestamp())?;
    Ok(build_artifact(
        chain,
        metadata,
        &leaf,
        leaf_not_before,
        leaf_not_after,
    ))
}

/// Validate a public chain against the metadata stored for one issued
/// certificate and return an owned artifact for delivery. This boundary does
/// not claim CSR or extension binding because the metadata-only row does not
/// contain the original CSR. External issuance must use the CSR-bound
/// verifier before this route is called.
pub fn verify_certificate_delivery_artifact_for_issued_metadata_at(
    chain: &[&[u8]],
    expected_leaf_sha256: &str,
    expected_subject: &str,
    expected_serial_number: &str,
    expected_not_before: NaiveDateTime,
    expected_not_after: NaiveDateTime,
    at: ASN1Time,
) -> Result<VerifiedCertificateArtifact, CertificateDeliveryError> {
    let metadata = verify_certificate_delivery_at(chain, expected_leaf_sha256, at)?;
    let leaf_der = chain.last().ok_or(CertificateDeliveryError::LeafParse)?;
    let (remaining, leaf) =
        X509Certificate::from_der(leaf_der).map_err(|_| CertificateDeliveryError::LeafParse)?;
    if !remaining.is_empty() {
        return Err(CertificateDeliveryError::LeafParse);
    }
    let leaf_not_before = as_utc_naive_datetime(leaf.validity.not_before.timestamp())?;
    let leaf_not_after = as_utc_naive_datetime(leaf.validity.not_after.timestamp())?;
    if leaf.subject().to_string() != expected_subject {
        return Err(CertificateDeliveryError::LeafSubjectMismatch);
    }
    if leaf.tbs_certificate.raw_serial_as_string() != expected_serial_number {
        return Err(CertificateDeliveryError::LeafSerialMismatch);
    }
    if leaf_not_before != expected_not_before || leaf_not_after != expected_not_after {
        return Err(CertificateDeliveryError::LeafValidityMismatch);
    }
    Ok(build_artifact(
        chain,
        metadata,
        &leaf,
        leaf_not_before,
        leaf_not_after,
    ))
}

fn build_artifact(
    chain: &[&[u8]],
    metadata: VerifiedCertificateDelivery,
    leaf: &X509Certificate<'_>,
    leaf_not_before: NaiveDateTime,
    leaf_not_after: NaiveDateTime,
) -> VerifiedCertificateArtifact {
    VerifiedCertificateArtifact {
        chain: chain.iter().map(|der| (*der).to_vec()).collect(),
        metadata,
        leaf_serial_number: leaf.tbs_certificate.raw_serial_as_string(),
        leaf_subject: leaf.subject().to_string(),
        leaf_public_key_sha256: hex::encode(Sha256::digest(leaf.public_key().raw)),
        leaf_not_before,
        leaf_not_after,
        extensions_bound: false,
    }
}

fn as_utc_naive_datetime(timestamp: i64) -> Result<NaiveDateTime, CertificateDeliveryError> {
    DateTime::<Utc>::from_timestamp(timestamp, 0)
        .map(|value| value.naive_utc())
        .ok_or(CertificateDeliveryError::LeafParse)
}

/// Validate a public chain, issued metadata, CSR identity, and CSR extension
/// declarations before returning an owned public artifact. The leaf extension
/// values must match the already verified CSR SAN, EKU, KeyUsage, and
/// BasicConstraints values. The profile policy remains the authority that
/// accepts or rejects those CSR declarations before signing.
pub fn verify_certificate_delivery_artifact_for_request_extensions_at(
    chain: &[&[u8]],
    expected_leaf_sha256: &str,
    verified_request: &VerifiedCertificateRequest,
    requested_extensions: &CsrRequestedExtensions,
    at: ASN1Time,
) -> Result<VerifiedCertificateArtifact, CertificateDeliveryError> {
    let mut artifact =
        verify_certificate_delivery_artifact_at(chain, expected_leaf_sha256, verified_request, at)?;
    let leaf_der = chain.last().ok_or(CertificateDeliveryError::LeafParse)?;
    let (remaining, leaf) =
        X509Certificate::from_der(leaf_der).map_err(|_| CertificateDeliveryError::LeafParse)?;
    if !remaining.is_empty() {
        return Err(CertificateDeliveryError::LeafParse);
    }
    validate_leaf_extensions(&leaf, requested_extensions)?;
    artifact.extensions_bound = true;
    Ok(artifact)
}

fn validate_leaf_extensions(
    leaf: &X509Certificate<'_>,
    requested: &CsrRequestedExtensions,
) -> Result<(), CertificateDeliveryError> {
    validate_extension_criticality(leaf, requested)?;
    let san_values = leaf_san_values(leaf)?;
    if san_values.dns_names != requested.dns_names() {
        return Err(CertificateDeliveryError::LeafExtensionMismatch("dns_names"));
    }
    if san_values.ip_addresses != requested.ip_addresses() {
        return Err(CertificateDeliveryError::LeafExtensionMismatch(
            "ip_addresses",
        ));
    }
    if san_values.uri_sans != requested.uri_sans() {
        return Err(CertificateDeliveryError::LeafExtensionMismatch("uri_sans"));
    }

    let actual_eku = leaf
        .extended_key_usage()
        .map_err(|_| CertificateDeliveryError::LeafExtensionParse)?
        .map(|extension| {
            if extension.value.any
                || extension.value.code_signing
                || extension.value.email_protection
                || extension.value.time_stamping
                || extension.value.ocsp_signing
                || !extension.value.other.is_empty()
            {
                return Err(CertificateDeliveryError::LeafExtensionMismatch("eku"));
            }
            Ok([
                (extension.value.server_auth, "serverauth"),
                (extension.value.client_auth, "clientauth"),
            ]
            .into_iter()
            .filter_map(|(enabled, name)| enabled.then_some(name.to_owned()))
            .collect::<Vec<_>>())
        })
        .transpose()?
        .unwrap_or_default();
    if actual_eku != requested.eku() {
        return Err(CertificateDeliveryError::LeafExtensionMismatch("eku"));
    }

    let actual_key_usage = leaf
        .key_usage()
        .map_err(|_| CertificateDeliveryError::LeafExtensionParse)?
        .map(|extension| key_usage_values(extension.value))
        .unwrap_or_default();
    if actual_key_usage != requested.key_usage() {
        return Err(CertificateDeliveryError::LeafExtensionMismatch("key_usage"));
    }

    let actual_basic_constraints = leaf
        .basic_constraints()
        .map_err(|_| CertificateDeliveryError::LeafExtensionParse)?
        .map(|extension| (extension.value.ca, extension.value.path_len_constraint));
    let requested_basic_constraints = requested
        .basic_constraints()
        .map(|extension| (extension.is_ca(), extension.path_len_constraint()));
    if actual_basic_constraints != requested_basic_constraints {
        return Err(CertificateDeliveryError::LeafExtensionMismatch(
            "basic_constraints",
        ));
    }
    Ok(())
}

fn validate_extension_criticality(
    leaf: &X509Certificate<'_>,
    requested: &CsrRequestedExtensions,
) -> Result<(), CertificateDeliveryError> {
    for (oid, field) in [
        ("2.5.29.17", "san_critical"),
        ("2.5.29.37", "eku_critical"),
        ("2.5.29.15", "key_usage_critical"),
        ("2.5.29.19", "basic_constraints_critical"),
    ] {
        let requested_critical = requested
            .extensions()
            .iter()
            .find(|extension| extension.oid() == oid)
            .map(|extension| extension.critical());
        let leaf_critical = leaf
            .extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == oid)
            .map(|extension| extension.critical);
        if requested_critical != leaf_critical {
            return Err(CertificateDeliveryError::LeafExtensionMismatch(field));
        }
    }
    Ok(())
}

fn leaf_san_values(leaf: &X509Certificate<'_>) -> Result<LeafSanValues, CertificateDeliveryError> {
    let Some(extension) = leaf
        .subject_alternative_name()
        .map_err(|_| CertificateDeliveryError::LeafExtensionParse)?
    else {
        return Ok(LeafSanValues::default());
    };
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut uri_sans = Vec::new();
    for name in &extension.value.general_names {
        match name {
            GeneralName::DNSName(value) => dns_names.push(value.to_ascii_lowercase()),
            GeneralName::IPAddress(value) => ip_addresses.push(ip_address(value)?),
            GeneralName::URI(value) => uri_sans.push((*value).to_owned()),
            _ => return Err(CertificateDeliveryError::LeafExtensionMismatch("san")),
        }
    }
    Ok(LeafSanValues {
        dns_names,
        ip_addresses,
        uri_sans,
    })
}

#[derive(Default)]
struct LeafSanValues {
    dns_names: Vec<String>,
    ip_addresses: Vec<String>,
    uri_sans: Vec<String>,
}

fn ip_address(value: &[u8]) -> Result<String, CertificateDeliveryError> {
    match value {
        [a, b, c, d] => Ok(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)).to_string()),
        [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] => Ok(IpAddr::V6(Ipv6Addr::new(
            u16::from_be_bytes([*a, *b]),
            u16::from_be_bytes([*c, *d]),
            u16::from_be_bytes([*e, *f]),
            u16::from_be_bytes([*g, *h]),
            u16::from_be_bytes([*i, *j]),
            u16::from_be_bytes([*k, *l]),
            u16::from_be_bytes([*m, *n]),
            u16::from_be_bytes([*o, *p]),
        ))
        .to_string()),
        _ => Err(CertificateDeliveryError::LeafExtensionMismatch("san_ip")),
    }
}

pub(crate) fn key_usage_values(usage: &x509_parser::extensions::KeyUsage) -> Vec<String> {
    [
        (usage.digital_signature(), "digitalsignature"),
        (usage.non_repudiation(), "nonrepudiation"),
        (usage.key_encipherment(), "keyencipherment"),
        (usage.data_encipherment(), "dataencipherment"),
        (usage.key_agreement(), "keyagreement"),
        (usage.key_cert_sign(), "keycertsign"),
        (usage.crl_sign(), "crlsign"),
        (usage.encipher_only(), "encipheronly"),
        (usage.decipher_only(), "decipheronly"),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name.to_owned()))
    .collect()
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
