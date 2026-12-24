//! Certificate profile constraints for the private CA signing boundary.
//!
//! The policy is deliberately independent from CSR parsing and certificate
//! generation.  Callers provide the already extracted request attributes;
//! this module checks that the attributes are allowed by a named profile and
//! only then converts them to the restricted signer request.

use std::{fmt, net::IpAddr, str::FromStr};

use crate::mtls_identity::parse_spiffe_uri;
use crate::private_ca_csr::VerifiedCsrExtensions;
use crate::private_ca_signer::{CertificateSignRequest, SignerBoundaryError};

/// The supported certificate profile families.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProfileType {
    /// A TLS server certificate with DNS or IP SANs and `serverAuth` EKU.
    Server,
    /// A TLS client certificate with one SPIFFE URI SAN and `clientAuth` EKU.
    Client,
    /// A workload certificate with one SPIFFE URI SAN and `clientAuth` EKU.
    Machine,
    /// An issuing intermediate certificate with CA basic constraints.
    Intermediate,
}

impl ProfileType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::Machine => "machine",
            Self::Intermediate => "intermediate",
        }
    }
}

impl fmt::Display for ProfileType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Profile names are persisted as lower-case values in the metadata model.
impl FromStr for ProfileType {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "server" => Ok(Self::Server),
            "client" => Ok(Self::Client),
            "machine" => Ok(Self::Machine),
            "intermediate" => Ok(Self::Intermediate),
            _ => Err(PolicyError::InvalidPolicy("profile_type")),
        }
    }
}

/// Values extracted from a CSR or an enrollment request before signing.
///
/// This structure contains metadata only.  It never contains a private key,
/// a CSR blob, or arbitrary signer input.  `spiffe_uri` is the one URI SAN
/// supported by client and machine profiles; server profiles use `dns_names`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CertificateRequestAttributes {
    pub order_id: String,
    pub subject: String,
    pub public_key_sha256: String,
    pub spiffe_uri: Option<String>,
    pub dns_names: Vec<String>,
    pub eku: Vec<String>,
    pub key_usage: Vec<String>,
    pub is_ca: bool,
    pub validity_seconds: u64,
}

impl CertificateRequestAttributes {
    /// Create the required request identity fields.  Optional profile fields
    /// can be supplied with the `with_*` helpers below.
    pub fn new(
        order_id: impl Into<String>,
        subject: impl Into<String>,
        public_key_sha256: impl Into<String>,
        validity_seconds: u64,
    ) -> Self {
        Self {
            order_id: order_id.into(),
            subject: subject.into(),
            public_key_sha256: public_key_sha256.into(),
            validity_seconds,
            ..Self::default()
        }
    }

    pub fn with_spiffe_uri(mut self, uri: impl Into<String>) -> Self {
        self.spiffe_uri = Some(uri.into());
        self
    }

    pub fn with_dns_names<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.dns_names = names.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_eku<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.eku = values.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_key_usage<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.key_usage = values.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_ca(mut self, is_ca: bool) -> Self {
        self.is_ca = is_ca;
        self
    }

    pub fn with_validity_seconds(mut self, validity_seconds: u64) -> Self {
        self.validity_seconds = validity_seconds;
        self
    }

    /// Validate this request with `policy` and build the restricted signer
    /// request in one operation.
    pub fn to_sign_request(
        &self,
        policy: &CertificateRequestPolicy,
    ) -> Result<CertificateSignRequest, PolicyError> {
        policy.validate_and_build(self)
    }
}

/// The immutable constraints for one certificate profile version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateRequestPolicy {
    pub trust_domain: String,
    pub profile_id: String,
    pub profile_type: ProfileType,
    pub max_validity_seconds: u64,
    /// Retained for metadata compatibility. Wildcard SANs are never allowed.
    pub allow_wildcard: bool,
}

impl CertificateRequestPolicy {
    pub fn new(
        trust_domain: impl Into<String>,
        profile_id: impl Into<String>,
        profile_type: ProfileType,
        max_validity_seconds: u64,
        allow_wildcard: bool,
    ) -> Self {
        Self {
            trust_domain: trust_domain.into(),
            profile_id: profile_id.into(),
            profile_type,
            max_validity_seconds,
            allow_wildcard,
        }
    }

    pub fn for_profile(
        trust_domain: impl Into<String>,
        profile_id: impl Into<String>,
        profile_type: ProfileType,
        max_validity_seconds: u64,
    ) -> Self {
        Self::new(
            trust_domain,
            profile_id,
            profile_type,
            max_validity_seconds,
            false,
        )
    }

    pub fn with_allow_wildcard(mut self, allow_wildcard: bool) -> Self {
        self.allow_wildcard = allow_wildcard;
        self
    }

    /// Check all profile constraints and convert the request to the existing
    /// restricted `CertificateSignRequest` contract.
    pub fn validate_and_build(
        &self,
        attributes: &CertificateRequestAttributes,
    ) -> Result<CertificateSignRequest, PolicyError> {
        self.validate(attributes)?;
        CertificateSignRequest::new(
            &self.trust_domain,
            &self.profile_id,
            &attributes.order_id,
            &attributes.subject,
            &attributes.public_key_sha256,
        )
        .map_err(PolicyError::SignerBoundary)
    }

    pub fn validate(&self, attributes: &CertificateRequestAttributes) -> Result<(), PolicyError> {
        validate_policy_required(&self.trust_domain, "trust_domain", 253)?;
        validate_policy_required(&self.profile_id, "profile_id", 255)?;
        validate_trust_domain(&self.trust_domain)?;
        if self.max_validity_seconds == 0 {
            return Err(PolicyError::InvalidPolicy("max_validity_seconds"));
        }
        validate_required(&attributes.order_id, "order_id")?;
        validate_required(&attributes.subject, "subject")?;
        if attributes.validity_seconds == 0
            || attributes.validity_seconds > self.max_validity_seconds
        {
            return Err(PolicyError::ValidityExceedsMax);
        }

        let eku = normalized_values(&attributes.eku, "eku")?;
        let key_usage = normalized_values(&attributes.key_usage, "key_usage")?;
        validate_sans(self, attributes)?;
        validate_profile_extensions(self.profile_type, attributes.is_ca, &eku, &key_usage)?;
        Ok(())
    }

    /// Validate extension declarations extracted from a proof-of-possession
    /// CSR.  The declarations remain candidates until this method accepts
    /// them; no CSR bytes or key material cross into the signer request.
    pub fn validate_csr_extensions(
        &self,
        extensions: &VerifiedCsrExtensions,
    ) -> Result<(), PolicyError> {
        self.validate_csr_extensions_with_expected_spiffe_uri(extensions, None)
    }

    /// Validate CSR extensions and, when supplied, bind the one SPIFFE URI to
    /// an already expected canonical URI from enrollment state.
    pub fn validate_csr_extensions_with_expected_spiffe_uri(
        &self,
        extensions: &VerifiedCsrExtensions,
        expected_spiffe_uri: Option<&str>,
    ) -> Result<(), PolicyError> {
        validate_policy_required(&self.trust_domain, "trust_domain", 253)?;
        validate_policy_required(&self.profile_id, "profile_id", 255)?;
        validate_trust_domain(&self.trust_domain)?;
        if self.max_validity_seconds == 0 {
            return Err(PolicyError::InvalidPolicy("max_validity_seconds"));
        }

        // SAN and EKU are request hints, not certificate-critical constraints.
        // Only the two constraints consumed by the profile policy may be
        // requested as critical extensions.
        for extension in &extensions.extensions {
            if extension.critical && extension.oid != "2.5.29.15" && extension.oid != "2.5.29.19" {
                return Err(PolicyError::InvalidRequest("critical_extension"));
            }
        }

        let basic_constraints = extensions
            .basic_constraints
            .as_ref()
            .ok_or(PolicyError::CaConstraint)?;

        let mut dns_names = extensions.dns_names.clone();
        dns_names.extend(extensions.ip_addresses.iter().cloned());
        let spiffe_uri = match self.profile_type {
            ProfileType::Client | ProfileType::Machine => {
                if extensions.uri_sans.len() != 1 {
                    return Err(if extensions.uri_sans.is_empty() {
                        PolicyError::MissingSan(self.profile_type.as_str())
                    } else {
                        PolicyError::InvalidSan("spiffe")
                    });
                }
                let candidate = parse_spiffe_uri(&extensions.uri_sans[0])
                    .map_err(|_| PolicyError::InvalidSan("spiffe"))?;
                if let Some(expected) = expected_spiffe_uri {
                    let expected = parse_spiffe_uri(expected)
                        .map_err(|_| PolicyError::InvalidSan("spiffe"))?;
                    if candidate.canonical_uri() != expected.canonical_uri() {
                        return Err(PolicyError::InvalidSan("spiffe_mismatch"));
                    }
                }
                Some(candidate.canonical_uri())
            }
            ProfileType::Server | ProfileType::Intermediate => {
                if !extensions.uri_sans.is_empty() {
                    return Err(PolicyError::UnexpectedSan(self.profile_type.as_str()));
                }
                None
            }
        };

        let is_ca = basic_constraints.is_ca;
        if !basic_constraints.is_ca && basic_constraints.path_len_constraint.is_some() {
            return Err(PolicyError::CaConstraint);
        }

        let attributes = CertificateRequestAttributes {
            spiffe_uri,
            dns_names,
            eku: extensions.eku.clone(),
            key_usage: extensions.key_usage.clone(),
            is_ca,
            ..CertificateRequestAttributes::default()
        };
        let eku = normalized_values(&attributes.eku, "eku")?;
        let key_usage = normalized_values(&attributes.key_usage, "key_usage")?;
        validate_sans(self, &attributes)?;
        validate_profile_extensions(self.profile_type, is_ca, &eku, &key_usage)
    }
}

/// Fail-closed errors returned before a signer boundary is called.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidPolicy(&'static str),
    InvalidRequest(&'static str),
    InvalidSan(&'static str),
    MissingSan(&'static str),
    UnexpectedSan(&'static str),
    InvalidEku,
    InvalidKeyUsage,
    EkuMismatch,
    KeyUsageMismatch,
    CaConstraint,
    ValidityExceedsMax,
    WildcardNotAllowed,
    WildcardInvalid,
    TrustDomainMismatch,
    SignerBoundary(SignerBoundaryError),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(field) => write!(formatter, "private_ca_policy_invalid:{field}"),
            Self::InvalidRequest(field) => write!(formatter, "private_ca_request_invalid:{field}"),
            Self::InvalidSan(reason) => write!(formatter, "private_ca_san_invalid:{reason}"),
            Self::MissingSan(profile) => write!(formatter, "private_ca_san_missing:{profile}"),
            Self::UnexpectedSan(profile) => {
                write!(formatter, "private_ca_san_unexpected:{profile}")
            }
            Self::InvalidEku => formatter.write_str("private_ca_eku_invalid"),
            Self::InvalidKeyUsage => formatter.write_str("private_ca_key_usage_invalid"),
            Self::EkuMismatch => formatter.write_str("private_ca_eku_profile_mismatch"),
            Self::KeyUsageMismatch => formatter.write_str("private_ca_key_usage_profile_mismatch"),
            Self::CaConstraint => formatter.write_str("private_ca_basic_constraints_invalid"),
            Self::ValidityExceedsMax => formatter.write_str("private_ca_validity_exceeds_max"),
            Self::WildcardNotAllowed => formatter.write_str("private_ca_wildcard_not_allowed"),
            Self::WildcardInvalid => formatter.write_str("private_ca_wildcard_invalid"),
            Self::TrustDomainMismatch => {
                formatter.write_str("private_ca_spiffe_trust_domain_mismatch")
            }
            Self::SignerBoundary(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyError {}

fn validate_policy_required(
    value: &str,
    field: &'static str,
    max_len: usize,
) -> Result<(), PolicyError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed != value {
        return Err(PolicyError::InvalidPolicy(field));
    }
    Ok(())
}

fn validate_required(value: &str, field: &'static str) -> Result<(), PolicyError> {
    if value.trim().is_empty() {
        return Err(PolicyError::InvalidRequest(field));
    }
    Ok(())
}

fn validate_trust_domain(value: &str) -> Result<(), PolicyError> {
    if value.trim() != value {
        return Err(PolicyError::InvalidPolicy("trust_domain"));
    }
    let value = value.trim();
    if value.len() > 253 || value.is_empty() {
        return Err(PolicyError::InvalidPolicy("trust_domain"));
    }
    for label in value.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        {
            return Err(PolicyError::InvalidPolicy("trust_domain"));
        }
    }
    Ok(())
}

fn normalized_values(values: &[String], field: &'static str) -> Result<Vec<String>, PolicyError> {
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() || value.len() > 128 {
            return Err(if field == "eku" {
                PolicyError::InvalidEku
            } else {
                PolicyError::InvalidKeyUsage
            });
        }
        let value = value.to_ascii_lowercase();
        if normalized.contains(&value) {
            return Err(if field == "eku" {
                PolicyError::InvalidEku
            } else {
                PolicyError::InvalidKeyUsage
            });
        }
        normalized.push(value);
    }
    Ok(normalized)
}

fn validate_sans(
    policy: &CertificateRequestPolicy,
    attributes: &CertificateRequestAttributes,
) -> Result<(), PolicyError> {
    let profile = policy.profile_type.as_str();
    match policy.profile_type {
        ProfileType::Server => {
            if attributes.spiffe_uri.is_some() {
                return Err(PolicyError::UnexpectedSan(profile));
            }
            if attributes.dns_names.is_empty() {
                return Err(PolicyError::MissingSan(profile));
            }
            for name in &attributes.dns_names {
                validate_dns_name(name)?;
            }
        }
        ProfileType::Client | ProfileType::Machine => {
            if !attributes.dns_names.is_empty() {
                return Err(PolicyError::UnexpectedSan(profile));
            }
            let uri = attributes
                .spiffe_uri
                .as_deref()
                .ok_or(PolicyError::MissingSan(profile))?;
            let candidate = parse_spiffe_uri(uri).map_err(|_| PolicyError::InvalidSan("spiffe"))?;
            if !candidate
                .trust_domain()
                .eq_ignore_ascii_case(policy.trust_domain.trim())
            {
                return Err(PolicyError::TrustDomainMismatch);
            }
        }
        ProfileType::Intermediate => {
            if attributes.spiffe_uri.is_some() || !attributes.dns_names.is_empty() {
                return Err(PolicyError::UnexpectedSan(profile));
            }
        }
    }
    Ok(())
}

fn validate_dns_name(name: &str) -> Result<(), PolicyError> {
    if name.is_empty() || name.len() > 253 || name != name.trim() {
        return Err(PolicyError::InvalidSan("dns"));
    }
    if name.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if name.contains('*') {
        return Err(PolicyError::WildcardNotAllowed);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.bytes().all(valid_dns_byte) {
            return Err(PolicyError::InvalidSan("dns"));
        }
        if !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        {
            return Err(PolicyError::InvalidSan("dns"));
        }
    }
    Ok(())
}

fn valid_dns_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

pub(crate) fn validate_profile_extensions(
    profile: ProfileType,
    is_ca: bool,
    eku: &[String],
    key_usage: &[String],
) -> Result<(), PolicyError> {
    let has = |values: &[String], expected: &str| values.iter().any(|value| value == expected);
    let leaf_key_usage = ["digitalsignature", "keyencipherment", "keyagreement"];
    match profile {
        ProfileType::Server => {
            if is_ca || eku.len() != 1 || !has(eku, "serverauth") {
                return Err(if is_ca {
                    PolicyError::CaConstraint
                } else {
                    PolicyError::EkuMismatch
                });
            }
            if key_usage.is_empty()
                || !has(key_usage, "digitalsignature")
                || key_usage
                    .iter()
                    .any(|value| !leaf_key_usage.contains(&value.as_str()))
            {
                return Err(PolicyError::KeyUsageMismatch);
            }
        }
        ProfileType::Client => {
            if is_ca || eku.len() != 1 || !has(eku, "clientauth") {
                return Err(if is_ca {
                    PolicyError::CaConstraint
                } else {
                    PolicyError::EkuMismatch
                });
            }
            if key_usage.is_empty()
                || !has(key_usage, "digitalsignature")
                || key_usage
                    .iter()
                    .any(|value| !leaf_key_usage.contains(&value.as_str()))
            {
                return Err(PolicyError::KeyUsageMismatch);
            }
        }
        ProfileType::Machine => {
            if is_ca
                || !has(eku, "clientauth")
                || eku
                    .iter()
                    .any(|value| value != "clientauth" && value != "serverauth")
            {
                return Err(if is_ca {
                    PolicyError::CaConstraint
                } else {
                    PolicyError::EkuMismatch
                });
            }
            if key_usage.is_empty()
                || !has(key_usage, "digitalsignature")
                || key_usage
                    .iter()
                    .any(|value| !leaf_key_usage.contains(&value.as_str()))
            {
                return Err(PolicyError::KeyUsageMismatch);
            }
        }
        ProfileType::Intermediate => {
            if !is_ca {
                return Err(PolicyError::CaConstraint);
            }
            if !eku.is_empty() {
                return Err(PolicyError::EkuMismatch);
            }
            if !has(key_usage, "keycertsign")
                || key_usage
                    .iter()
                    .any(|value| value != "keycertsign" && value != "crlsign")
            {
                return Err(PolicyError::KeyUsageMismatch);
            }
        }
    }
    Ok(())
}
