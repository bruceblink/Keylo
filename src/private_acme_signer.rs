//! Admission-bound metadata for the private ACME signer process.
//!
//! The request contains no CSR, certificate, PEM or key bytes. A prepared
//! policy pins one durable admission and its verified order context.

use std::{collections::HashSet, error::Error, fmt, net::IpAddr};

use serde::{Deserialize, Serialize};

use crate::{
    models::{
        PrivateAcmeFinalizeAdmission, PrivateAcmeOrderName,
        PRIVATE_ACME_AUTHORIZATION_STATUS_VALID, PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_ca_signer::{CertificateSignResult, SignerBoundaryError},
};

#[cfg(unix)]
#[path = "private_acme_signer_result.rs"]
mod result;
#[cfg(unix)]
pub(crate) use result::valid_result_code;
#[cfg(unix)]
pub use result::{
    AcmeFinalizeSignerStoredOutcome, AcmeFinalizeSignerStoredResult,
    RestrictedAcmeFinalizeSignerResultReader,
};

const MAX_DNS_NAMES: usize = 100;
const MAX_CONFIG_JSON_BYTES: usize = 128 * 1024;

/// One exact DNS authorization copied from the database order snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeSignerAuthorizedName {
    dns_name: String,
    grant_id: String,
}

impl AcmeSignerAuthorizedName {
    pub fn dns_name(&self) -> &str {
        &self.dns_name
    }

    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }
}

/// Bounded, metadata-only ACME input for one signer call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeFinalizeSignerRequest {
    admission_id: String,
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    account_id: String,
    order_id: String,
    profile_id: String,
    profile_version: i64,
    issuer_provider_id: String,
    request_sha256: String,
    public_key_sha256: String,
    subject: String,
    names: Vec<AcmeSignerAuthorizedName>,
    dns_san_critical: bool,
    effective_eku: Vec<String>,
    effective_key_usage: Vec<String>,
}

impl AcmeFinalizeSignerRequest {
    pub fn admission_id(&self) -> &str {
        &self.admission_id
    }

    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    pub fn organization_id(&self) -> Option<&str> {
        self.organization_id.as_deref()
    }

    pub fn trust_domain_id(&self) -> &str {
        &self.trust_domain_id
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn order_id(&self) -> &str {
        &self.order_id
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub const fn profile_version(&self) -> i64 {
        self.profile_version
    }

    pub fn issuer_provider_id(&self) -> &str {
        &self.issuer_provider_id
    }

    pub fn request_sha256(&self) -> &str {
        &self.request_sha256
    }

    pub fn public_key_sha256(&self) -> &str {
        &self.public_key_sha256
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn names(&self) -> &[AcmeSignerAuthorizedName] {
        &self.names
    }

    pub fn dns_names(&self) -> Vec<String> {
        self.names
            .iter()
            .map(|name| name.dns_name.clone())
            .collect()
    }

    pub const fn dns_san_critical(&self) -> bool {
        self.dns_san_critical
    }

    pub fn effective_eku(&self) -> &[String] {
        &self.effective_eku
    }

    pub fn effective_key_usage(&self) -> &[String] {
        &self.effective_key_usage
    }

    pub(crate) fn from_verified_admission(
        admission: &PrivateAcmeFinalizeAdmission,
        order: &crate::models::PrivateAcmeOrder,
        names: &[PrivateAcmeOrderName],
        csr: &VerifiedAcmeFinalizeCsr,
    ) -> Result<Self, AcmeFinalizeSignerRequestError> {
        validate_admission_binding(admission, order, names, csr)?;
        let requested = csr.requested_extensions();
        let dns_san_critical = requested
            .extensions()
            .iter()
            .find(|extension| extension.oid() == "2.5.29.17")
            .map(|extension| extension.critical())
            .ok_or(AcmeFinalizeSignerRequestError::DnsSanMissing)?;
        let request = Self {
            admission_id: admission.id.clone(),
            tenant_id: admission.tenant_id.clone(),
            organization_id: admission.organization_id.clone(),
            trust_domain_id: admission.trust_domain_id.clone(),
            account_id: admission.account_id.clone(),
            order_id: admission.order_id.clone(),
            profile_id: admission.profile_id.clone(),
            profile_version: admission.profile_version,
            issuer_provider_id: admission.issuer_provider_id.clone(),
            request_sha256: admission.request_sha256.clone(),
            public_key_sha256: admission.public_key_sha256.clone(),
            subject: csr.request().subject().to_owned(),
            names: names
                .iter()
                .map(|name| AcmeSignerAuthorizedName {
                    dns_name: name.dns_name.clone(),
                    grant_id: name.grant_id.clone(),
                })
                .collect(),
            dns_san_critical,
            effective_eku: csr.effective_eku().to_vec(),
            effective_key_usage: csr.effective_key_usage().to_vec(),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), AcmeFinalizeSignerRequestError> {
        for value in [
            self.admission_id.as_str(),
            self.trust_domain_id.as_str(),
            self.account_id.as_str(),
            self.order_id.as_str(),
            self.profile_id.as_str(),
            self.issuer_provider_id.as_str(),
        ] {
            if value.trim().is_empty() || value.len() > 255 || has_control(value) {
                return Err(AcmeFinalizeSignerRequestError::InvalidField);
            }
        }
        for value in [self.tenant_id.as_deref(), self.organization_id.as_deref()]
            .into_iter()
            .flatten()
        {
            if value.trim().is_empty() || value.len() > 255 || has_control(value) {
                return Err(AcmeFinalizeSignerRequestError::InvalidField);
            }
        }
        if (self.tenant_id.is_some() != self.organization_id.is_some())
            || self.profile_version <= 0
            || self.subject.len() > 512
            || has_control(&self.subject)
        {
            return Err(AcmeFinalizeSignerRequestError::InvalidField);
        }
        validate_digest(&self.request_sha256)?;
        validate_digest(&self.public_key_sha256)?;
        validate_names(&self.names)?;
        if self.effective_eku.len() != 1
            || self.effective_eku[0] != "serverauth"
            || self.effective_key_usage.is_empty()
            || !self
                .effective_key_usage
                .iter()
                .any(|usage| usage == "digitalsignature")
            || self.effective_key_usage.iter().any(|usage| {
                !matches!(
                    usage.as_str(),
                    "digitalsignature" | "keyencipherment" | "keyagreement"
                )
            })
        {
            return Err(AcmeFinalizeSignerRequestError::ProfileMismatch);
        }
        Ok(())
    }

    fn to_wire(&self) -> AcmeFinalizeSignerRequestWire {
        AcmeFinalizeSignerRequestWire {
            admission_id: self.admission_id.clone(),
            tenant_id: self.tenant_id.clone(),
            organization_id: self.organization_id.clone(),
            trust_domain_id: self.trust_domain_id.clone(),
            account_id: self.account_id.clone(),
            order_id: self.order_id.clone(),
            profile_id: self.profile_id.clone(),
            profile_version: self.profile_version,
            issuer_provider_id: self.issuer_provider_id.clone(),
            request_sha256: self.request_sha256.clone(),
            public_key_sha256: self.public_key_sha256.clone(),
            subject: self.subject.clone(),
            names: self
                .names
                .iter()
                .map(|name| AcmeSignerAuthorizedNameWire {
                    dns_name: name.dns_name.clone(),
                    grant_id: name.grant_id.clone(),
                })
                .collect(),
            dns_san_critical: self.dns_san_critical,
            effective_eku: self.effective_eku.clone(),
            effective_key_usage: self.effective_key_usage.clone(),
        }
    }
}

/// Startup policy that pins the signer process to one verified admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeFinalizeSignerPolicy {
    expected: AcmeFinalizeSignerRequest,
}

impl AcmeFinalizeSignerPolicy {
    pub(crate) fn from_verified_admission(
        admission: &PrivateAcmeFinalizeAdmission,
        order: &crate::models::PrivateAcmeOrder,
        names: &[PrivateAcmeOrderName],
        csr: &VerifiedAcmeFinalizeCsr,
    ) -> Result<Self, AcmeFinalizeSignerRequestError> {
        Ok(Self {
            expected: AcmeFinalizeSignerRequest::from_verified_admission(
                admission, order, names, csr,
            )?,
        })
    }

    pub fn from_config_json(value: &str) -> Result<Self, AcmeFinalizeSignerRequestError> {
        if value.len() > MAX_CONFIG_JSON_BYTES {
            return Err(AcmeFinalizeSignerRequestError::TooLarge);
        }
        let wire: AcmeFinalizeSignerPolicyWire = serde_json::from_str(value)
            .map_err(|_| AcmeFinalizeSignerRequestError::InvalidField)?;
        let expected = wire
            .expected
            .into_request()
            .map_err(|_| AcmeFinalizeSignerRequestError::InvalidField)?;
        Ok(Self { expected })
    }

    pub fn to_config_json(&self) -> Result<String, AcmeFinalizeSignerRequestError> {
        let wire = AcmeFinalizeSignerPolicyWire {
            expected: self.expected.to_wire(),
        };
        serde_json::to_string(&wire).map_err(|_| AcmeFinalizeSignerRequestError::InvalidField)
    }

    pub(crate) fn request_wire(&self) -> AcmeFinalizeSignerRequestWire {
        self.expected.to_wire()
    }

    pub fn admission_id(&self) -> &str {
        self.expected.admission_id()
    }

    pub fn request_sha256(&self) -> &str {
        self.expected.request_sha256()
    }

    pub fn public_key_sha256(&self) -> &str {
        self.expected.public_key_sha256()
    }

    pub fn issuer_provider_id(&self) -> &str {
        self.expected.issuer_provider_id()
    }

    pub fn subject(&self) -> &str {
        self.expected.subject()
    }

    pub fn dns_names(&self) -> Vec<String> {
        self.expected.dns_names()
    }

    pub const fn dns_san_critical(&self) -> bool {
        self.expected.dns_san_critical()
    }

    pub fn effective_eku(&self) -> &[String] {
        self.expected.effective_eku()
    }

    pub fn effective_key_usage(&self) -> &[String] {
        self.expected.effective_key_usage()
    }

    pub(crate) fn accepts(&self, request: &AcmeFinalizeSignerRequest) -> bool {
        self.expected == *request
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcmeFinalizeSignerRequestWire {
    pub(crate) admission_id: String,
    pub(crate) tenant_id: Option<String>,
    pub(crate) organization_id: Option<String>,
    pub(crate) trust_domain_id: String,
    pub(crate) account_id: String,
    pub(crate) order_id: String,
    pub(crate) profile_id: String,
    pub(crate) profile_version: i64,
    pub(crate) issuer_provider_id: String,
    pub(crate) request_sha256: String,
    pub(crate) public_key_sha256: String,
    pub(crate) subject: String,
    pub(crate) names: Vec<AcmeSignerAuthorizedNameWire>,
    pub(crate) dns_san_critical: bool,
    pub(crate) effective_eku: Vec<String>,
    pub(crate) effective_key_usage: Vec<String>,
}

impl AcmeFinalizeSignerRequestWire {
    pub(crate) fn into_request(
        self,
    ) -> Result<AcmeFinalizeSignerRequest, AcmeFinalizeSignerRequestError> {
        let request = AcmeFinalizeSignerRequest {
            admission_id: self.admission_id,
            tenant_id: self.tenant_id,
            organization_id: self.organization_id,
            trust_domain_id: self.trust_domain_id,
            account_id: self.account_id,
            order_id: self.order_id,
            profile_id: self.profile_id,
            profile_version: self.profile_version,
            issuer_provider_id: self.issuer_provider_id,
            request_sha256: self.request_sha256,
            public_key_sha256: self.public_key_sha256,
            subject: self.subject,
            names: self
                .names
                .into_iter()
                .map(|name| AcmeSignerAuthorizedName {
                    dns_name: name.dns_name,
                    grant_id: name.grant_id,
                })
                .collect(),
            dns_san_critical: self.dns_san_critical,
            effective_eku: self.effective_eku,
            effective_key_usage: self.effective_key_usage,
        };
        request.validate()?;
        Ok(request)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcmeSignerAuthorizedNameWire {
    pub(crate) dns_name: String,
    pub(crate) grant_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct AcmeFinalizeSignerPolicyWire {
    expected: AcmeFinalizeSignerRequestWire,
}

/// Response from the ACME-specific signer wire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeFinalizeSignerResponse {
    Completed {
        admission_id: String,
        result: CertificateSignResult,
    },
    Rejected {
        admission_id: String,
        code: String,
    },
}

impl AcmeFinalizeSignerResponse {
    pub fn admission_id(&self) -> &str {
        match self {
            Self::Completed { admission_id, .. } | Self::Rejected { admission_id, .. } => {
                admission_id
            }
        }
    }

    pub fn sign_result(&self) -> Option<&CertificateSignResult> {
        match self {
            Self::Completed { result, .. } => Some(result),
            Self::Rejected { .. } => None,
        }
    }

    pub fn rejection_code(&self) -> Option<&str> {
        match self {
            Self::Completed { .. } => None,
            Self::Rejected { code, .. } => Some(code),
        }
    }
}

/// Restricted ACME signer implementation. The generic signer trait remains
/// unchanged, so an old generic peer cannot receive this request type.
pub trait RestrictedAcmeFinalizeSigner: Send + Sync {
    fn sign_acme_finalize(
        &self,
        request: &AcmeFinalizeSignerRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError>;
}

/// Validation errors for the admission-bound signer request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcmeFinalizeSignerRequestError {
    InvalidField,
    InvalidDigest,
    DnsSanMissing,
    BindingMismatch,
    NameSetMismatch,
    ProfileMismatch,
    TooLarge,
}

impl AcmeFinalizeSignerRequestError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidField => "private_acme_signer_request_invalid",
            Self::InvalidDigest => "private_acme_signer_request_digest_invalid",
            Self::DnsSanMissing => "private_acme_signer_request_dns_san_missing",
            Self::BindingMismatch => "private_acme_signer_admission_binding_mismatch",
            Self::NameSetMismatch => "private_acme_signer_request_name_set_mismatch",
            Self::ProfileMismatch => "private_acme_signer_request_profile_mismatch",
            Self::TooLarge => "private_acme_signer_config_too_large",
        }
    }
}

impl fmt::Display for AcmeFinalizeSignerRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for AcmeFinalizeSignerRequestError {}

fn validate_admission_binding(
    admission: &PrivateAcmeFinalizeAdmission,
    order: &crate::models::PrivateAcmeOrder,
    names: &[PrivateAcmeOrderName],
    csr: &VerifiedAcmeFinalizeCsr,
) -> Result<(), AcmeFinalizeSignerRequestError> {
    if order.status != PRIVATE_ACME_ORDER_STATUS_READY
        || names.is_empty()
        || names
            .iter()
            .any(|name| name.authorization_status != PRIVATE_ACME_AUTHORIZATION_STATUS_VALID)
        || admission.tenant_id != order.tenant_id
        || admission.organization_id != order.organization_id
        || admission.trust_domain_id != order.trust_domain_id
        || admission.account_id != order.account_id
        || admission.order_id != order.id
        || admission.profile_id != order.profile_id
        || admission.profile_version != order.profile_version
        || admission.issuer_provider_id != order.issuer_provider_id
        || admission.request_sha256 != csr.request().request_sha256()
        || admission.public_key_sha256 != csr.request().public_key_sha256()
    {
        return Err(AcmeFinalizeSignerRequestError::BindingMismatch);
    }
    let dns_names = names
        .iter()
        .map(|name| name.dns_name.clone())
        .collect::<Vec<_>>();
    csr.verify_order_names(&dns_names)
        .map_err(|_| AcmeFinalizeSignerRequestError::NameSetMismatch)
}

fn validate_names(
    names: &[AcmeSignerAuthorizedName],
) -> Result<(), AcmeFinalizeSignerRequestError> {
    if names.is_empty() || names.len() > MAX_DNS_NAMES {
        return Err(AcmeFinalizeSignerRequestError::InvalidField);
    }
    let mut seen_names = HashSet::with_capacity(names.len());
    let mut seen_grants = HashSet::with_capacity(names.len());
    for name in names {
        if !is_canonical_dns_name(&name.dns_name)
            || name.grant_id.trim().is_empty()
            || name.grant_id.len() > 255
            || has_control(&name.grant_id)
            || !seen_names.insert(name.dns_name.as_str())
            || !seen_grants.insert(name.grant_id.as_str())
        {
            return Err(AcmeFinalizeSignerRequestError::InvalidField);
        }
    }
    Ok(())
}

fn is_canonical_dns_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value == value.to_ascii_lowercase()
        && value.parse::<IpAddr>().is_err()
        && value.split('.').count() >= 2
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn validate_digest(value: &str) -> Result<(), AcmeFinalizeSignerRequestError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AcmeFinalizeSignerRequestError::InvalidDigest);
    }
    Ok(())
}

fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

#[cfg(test)]
#[path = "private_acme_signer_tests.rs"]
mod tests;
