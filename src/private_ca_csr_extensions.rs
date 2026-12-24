//! Owned CSR `ExtensionRequest` metadata for the private CA boundary.
//!
//! [`crate::private_ca_csr::verify_csr`] performs the complete PKCS#10 parse,
//! structure checks, and proof-of-possession verification.  This module then
//! parses the same DER value to copy the small extension allowlist into owned
//! metadata.  No DER, parser-backed references, or private-key material leave
//! this boundary.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};
use url::Url;
use x509_parser::{
    asn1_rs::{Any, FromDer, Oid, Tag},
    extensions::GeneralName,
    oid_registry::{
        OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE,
        OID_X509_EXT_SUBJECT_ALT_NAME,
    },
    prelude::{ParsedCriAttribute, ParsedExtension, X509CertificationRequest},
};

use crate::private_ca_csr::{verify_csr, CsrError, VerifiedCertificateRequest};

/// One extension declaration retained from a CSR's ExtensionRequest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CsrRequestedExtension {
    pub oid: String,
    pub critical: bool,
}

impl CsrRequestedExtension {
    pub fn oid(&self) -> &str {
        &self.oid
    }

    pub fn critical(&self) -> bool {
        self.critical
    }
}

/// Basic Constraints requested by a CSR.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCsrBasicConstraints {
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
}

impl VerifiedCsrBasicConstraints {
    pub fn is_ca(&self) -> bool {
        self.is_ca
    }

    pub fn path_len_constraint(&self) -> Option<u32> {
        self.path_len_constraint
    }
}

/// Normalized, owned extension declarations carried by a verified CSR.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCsrExtensions {
    /// Extension OIDs and critical flags in the order used by the CSR.
    pub extensions: Vec<CsrRequestedExtension>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<String>,
    pub uri_sans: Vec<String>,
    pub eku: Vec<String>,
    pub key_usage: Vec<String>,
    pub basic_constraints: Option<VerifiedCsrBasicConstraints>,
}

impl VerifiedCsrExtensions {
    pub fn extensions(&self) -> &[CsrRequestedExtension] {
        &self.extensions
    }

    pub fn dns_names(&self) -> &[String] {
        &self.dns_names
    }

    pub fn ip_addresses(&self) -> &[String] {
        &self.ip_addresses
    }

    pub fn uri_sans(&self) -> &[String] {
        &self.uri_sans
    }

    pub fn eku(&self) -> &[String] {
        &self.eku
    }

    pub fn key_usage(&self) -> &[String] {
        &self.key_usage
    }

    pub fn basic_constraints(&self) -> Option<&VerifiedCsrBasicConstraints> {
        self.basic_constraints.as_ref()
    }
}

/// Public name used by the CSR extraction boundary.
pub type CsrRequestedExtensions = VerifiedCsrExtensions;

/// Parse and verify a CSR, returning its existing metadata and owned
/// ExtensionRequest declarations.
pub fn verify_csr_and_extract_extensions(
    der: &[u8],
) -> Result<(VerifiedCertificateRequest, CsrRequestedExtensions), CsrError> {
    // The existing verifier is the proof-of-possession boundary.  It also
    // rejects trailing bytes, unsupported attributes, and malformed known
    // extensions before this metadata-only extraction runs.
    let verified = verify_csr(der)?;
    let (_, csr) = X509CertificationRequest::from_der(der).map_err(|_| CsrError::Parse)?;
    let extensions = extract_extensions(&csr)?;
    Ok((verified, extensions))
}

/// Compatibility alias retained for callers of the first T4.2 CSR slice.
pub fn verify_csr_with_extensions(
    der: &[u8],
) -> Result<(VerifiedCertificateRequest, VerifiedCsrExtensions), CsrError> {
    verify_csr_and_extract_extensions(der)
}

/// Return only the owned extension metadata from a verified CSR.
pub fn extract_csr_extensions(der: &[u8]) -> Result<VerifiedCsrExtensions, CsrError> {
    verify_csr_and_extract_extensions(der).map(|(_, extensions)| extensions)
}

/// Descriptive alias for [`verify_csr_with_extensions`].
pub fn parse_and_verify_csr_with_extensions(
    der: &[u8],
) -> Result<(VerifiedCertificateRequest, VerifiedCsrExtensions), CsrError> {
    verify_csr_with_extensions(der)
}

fn extract_extensions(
    csr: &X509CertificationRequest<'_>,
) -> Result<VerifiedCsrExtensions, CsrError> {
    let mut extensions = VerifiedCsrExtensions::default();
    let mut extension_request_seen = false;
    let mut extension_oids = HashSet::new();

    for attribute in csr.certification_request_info.iter_attributes() {
        let ParsedCriAttribute::ExtensionRequest(request) = attribute.parsed_attribute() else {
            return Err(CsrError::InvalidAttributes);
        };
        if extension_request_seen {
            return Err(CsrError::InvalidAttributes);
        }
        extension_request_seen = true;
        for extension in &request.extensions {
            let oid = extension.oid.to_id_string();
            if !extension_oids.insert(oid.clone()) {
                return Err(CsrError::InvalidAttributes);
            }
            if !matches!(
                oid.as_str(),
                "2.5.29.17" | "2.5.29.37" | "2.5.29.15" | "2.5.29.19"
            ) {
                return Err(CsrError::InvalidAttributes);
            }
            extensions.extensions.push(CsrRequestedExtension {
                oid,
                critical: extension.critical,
            });
            match extension.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san)
                    if extension.oid == OID_X509_EXT_SUBJECT_ALT_NAME =>
                {
                    extract_subject_alternative_names(san, &mut extensions)?;
                }
                ParsedExtension::ExtendedKeyUsage(_)
                    if extension.oid == OID_X509_EXT_EXTENDED_KEY_USAGE =>
                {
                    extensions.eku = parse_extended_key_usage(extension.value)?;
                }
                ParsedExtension::KeyUsage(usage) if extension.oid == OID_X509_EXT_KEY_USAGE => {
                    extensions.key_usage = normalize_key_usage(extension.value, usage.flags)?;
                }
                ParsedExtension::BasicConstraints(constraints)
                    if extension.oid == OID_X509_EXT_BASIC_CONSTRAINTS =>
                {
                    extensions.basic_constraints = Some(VerifiedCsrBasicConstraints {
                        is_ca: constraints.ca,
                        path_len_constraint: constraints.path_len_constraint,
                    });
                }
                _ => return Err(CsrError::InvalidAttributes),
            }
        }
    }

    Ok(extensions)
}

fn extract_subject_alternative_names(
    san: &x509_parser::extensions::SubjectAlternativeName<'_>,
    extensions: &mut VerifiedCsrExtensions,
) -> Result<(), CsrError> {
    if san.general_names.is_empty() {
        return Err(CsrError::InvalidAttributes);
    }
    let mut seen = HashSet::new();
    for name in &san.general_names {
        match name {
            GeneralName::DNSName(name) => {
                let name = normalize_dns_name(name)?;
                if !seen.insert(format!("dns:{name}")) {
                    return Err(CsrError::InvalidAttributes);
                }
                extensions.dns_names.push(name);
            }
            GeneralName::IPAddress(value) => {
                let value = normalize_ip_address(value)?;
                if !seen.insert(format!("ip:{value}")) {
                    return Err(CsrError::InvalidAttributes);
                }
                extensions.ip_addresses.push(value);
            }
            GeneralName::URI(value) => {
                let value = normalize_uri(value)?;
                if !seen.insert(format!("uri:{value}")) {
                    return Err(CsrError::InvalidAttributes);
                }
                extensions.uri_sans.push(value);
            }
            _ => return Err(CsrError::InvalidAttributes),
        }
    }
    Ok(())
}

fn parse_extended_key_usage(value: &[u8]) -> Result<Vec<String>, CsrError> {
    let (remaining, oids) =
        Vec::<Oid<'_>>::from_der(value).map_err(|_| CsrError::InvalidAttributes)?;
    if !remaining.is_empty() || oids.is_empty() {
        return Err(CsrError::InvalidAttributes);
    }
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(oids.len());
    for oid in oids {
        let id = oid.to_id_string();
        if !seen.insert(id.clone()) {
            return Err(CsrError::InvalidAttributes);
        }
        normalized.push(match id.as_str() {
            "1.3.6.1.5.5.7.3.1" => "serverauth".to_owned(),
            "1.3.6.1.5.5.7.3.2" => "clientauth".to_owned(),
            _ => return Err(CsrError::InvalidAttributes),
        });
    }
    Ok(normalized)
}

fn normalize_key_usage(value: &[u8], flags: u16) -> Result<Vec<String>, CsrError> {
    let (remaining, bit_string) = Any::from_der(value).map_err(|_| CsrError::InvalidAttributes)?;
    if !remaining.is_empty() || bit_string.tag() != Tag::BitString {
        return Err(CsrError::InvalidAttributes);
    }
    let bit_string = bit_string
        .as_bitstring()
        .map_err(|_| CsrError::InvalidAttributes)?;
    if bit_string.data.is_empty()
        || bit_string.unused_bits > 7
        || bit_string.data.len() > 2
        || (bit_string.unused_bits > 0
            && bit_string
                .data
                .last()
                .is_some_and(|last| last & ((1_u8 << bit_string.unused_bits) - 1) != 0))
        || flags == 0
        || flags & !0x01ff != 0
    {
        return Err(CsrError::InvalidAttributes);
    }
    let names = [
        (1 << 0, "digitalsignature"),
        (1 << 1, "nonrepudiation"),
        (1 << 2, "keyencipherment"),
        (1 << 3, "dataencipherment"),
        (1 << 4, "keyagreement"),
        (1 << 5, "keycertsign"),
        (1 << 6, "crlsign"),
        (1 << 7, "encipheronly"),
        (1 << 8, "decipheronly"),
    ];
    Ok(names
        .into_iter()
        .filter_map(|(bit, name)| (flags & bit != 0).then_some(name.to_owned()))
        .collect())
}

fn normalize_dns_name(value: &str) -> Result<String, CsrError> {
    if value.is_empty() || value.len() > 253 || value != value.trim() {
        return Err(CsrError::InvalidAttributes);
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CsrError::InvalidAttributes);
        }
        if label != "*"
            && (!label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric())
        {
            return Err(CsrError::InvalidAttributes);
        }
    }
    Ok(value.to_ascii_lowercase())
}

fn normalize_ip_address(value: &[u8]) -> Result<String, CsrError> {
    let address = match value {
        [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
        [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] => IpAddr::V6(Ipv6Addr::from([
            *a, *b, *c, *d, *e, *f, *g, *h, *i, *j, *k, *l, *m, *n, *o, *p,
        ])),
        _ => return Err(CsrError::InvalidAttributes),
    };
    Ok(address.to_string())
}

fn normalize_uri(value: &str) -> Result<String, CsrError> {
    if value.is_empty() || value != value.trim() || value.chars().any(char::is_whitespace) {
        return Err(CsrError::InvalidAttributes);
    }
    let parsed = Url::parse(value).map_err(|_| CsrError::InvalidAttributes)?;
    if parsed.scheme().eq_ignore_ascii_case("spiffe") {
        let candidate = crate::mtls_identity::parse_spiffe_uri(value)
            .map_err(|_| CsrError::InvalidAttributes)?;
        return Ok(candidate.canonical_uri());
    }
    Ok(parsed.to_string())
}
