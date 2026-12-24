use chrono::NaiveDateTime;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use std::{error::Error, fmt};

pub const TRUST_DOMAIN_STATUS_ACTIVE: &str = "active";
pub const TRUST_DOMAIN_STATUS_DISABLED: &str = "disabled";
pub const TRUST_DOMAIN_STATUS_RETIRED: &str = "retired";

pub const CERTIFICATE_PROFILE_STATUS_DRAFT: &str = "draft";
pub const CERTIFICATE_PROFILE_STATUS_ACTIVE: &str = "active";
pub const CERTIFICATE_PROFILE_STATUS_RETIRED: &str = "retired";
pub const CERTIFICATE_PROFILE_STATUS_REVOKED: &str = "revoked";

pub const ISSUER_PROVIDER_STATUS_REGISTERED: &str = "registered";
pub const ISSUER_PROVIDER_STATUS_ENABLED: &str = "enabled";
pub const ISSUER_PROVIDER_STATUS_DISABLED: &str = "disabled";
pub const ISSUER_PROVIDER_STATUS_RETIRED: &str = "retired";

pub const ENROLLMENT_STATUS_PENDING: &str = "pending";
pub const ENROLLMENT_STATUS_APPROVED: &str = "approved";
pub const ENROLLMENT_STATUS_REJECTED: &str = "rejected";
pub const ENROLLMENT_STATUS_CANCELLED: &str = "cancelled";
pub const ENROLLMENT_STATUS_COMPLETED: &str = "completed";

pub const CERTIFICATE_ORDER_STATUS_PENDING: &str = "pending";
pub const CERTIFICATE_ORDER_STATUS_PROCESSING: &str = "processing";
pub const CERTIFICATE_ORDER_STATUS_ISSUED: &str = "issued";
pub const CERTIFICATE_ORDER_STATUS_FAILED: &str = "failed";
pub const CERTIFICATE_ORDER_STATUS_CANCELLED: &str = "cancelled";

pub const CERTIFICATE_STATUS_ISSUED: &str = "issued";
pub const CERTIFICATE_STATUS_REVOKED: &str = "revoked";
pub const CERTIFICATE_STATUS_EXPIRED: &str = "expired";
pub const CERTIFICATE_STATUS_SUPERSEDED: &str = "superseded";

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct TrustDomain {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub name: String,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct CreateTrustDomainParams<'a> {
    pub organization_id: Option<&'a str>,
    pub name: &'a str,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct CertificateProfile {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub name: String,
    pub version: i64,
    pub profile_type: String,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct CreateCertificateProfileParams<'a> {
    pub trust_domain_id: &'a str,
    pub name: &'a str,
    pub version: i64,
    pub profile_type: &'a str,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct IssuerProvider {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub name: String,
    pub provider_type: String,
    pub status: String,
    pub endpoint: Option<String>,
    pub trusted_root_sha256: Option<String>,
    pub issuing_ca_sha256: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct RegisterIssuerProviderParams<'a> {
    pub trust_domain_id: &'a str,
    pub name: &'a str,
    pub provider_type: &'a str,
    pub endpoint: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct CertificateEnrollment {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub profile_id: String,
    pub issuer_provider_id: Option<String>,
    pub subject: String,
    pub idempotency_key: String,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct CreateEnrollmentParams<'a> {
    pub trust_domain_id: &'a str,
    pub profile_id: &'a str,
    pub issuer_provider_id: Option<&'a str>,
    pub subject: &'a str,
    pub idempotency_key: &'a str,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct CertificateOrder {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub enrollment_id: String,
    pub trust_domain_id: String,
    pub profile_id: String,
    pub issuer_provider_id: Option<String>,
    pub request_digest: String,
    pub idempotency_key: String,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct CreateCertificateOrderParams<'a> {
    pub enrollment_id: &'a str,
    pub request_digest: &'a str,
    pub idempotency_key: &'a str,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct IssuedCertificate {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub order_id: String,
    pub trust_domain_id: String,
    pub profile_id: String,
    pub serial_number: String,
    pub certificate_sha256: String,
    pub subject: String,
    pub status: String,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// One issued certificate that is eligible for a later renewal task.
///
/// The query that creates this value has already applied the issued status,
/// validity window, revocation and ordering rules. The row remains metadata
/// only; it does not contain a certificate or private key.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct CertificateRenewalCandidate {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub order_id: String,
    pub trust_domain_id: String,
    pub profile_id: String,
    pub serial_number: String,
    pub certificate_sha256: String,
    pub subject: String,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct RecordCertificateParams<'a> {
    pub order_id: &'a str,
    pub serial_number: &'a str,
    pub certificate_sha256: &'a str,
    pub subject: &'a str,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct CertificateRevocation {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub certificate_id: String,
    pub reason: String,
    pub revoked_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

/// Metadata for one revoked certificate in a trust-domain CRL source.
///
/// This value deliberately contains no certificate bytes, PEM, CSR or private
/// key material. `id` is the immutable revocation row identifier and is used as
/// the deterministic tie breaker after `revoked_at` when a snapshot is sorted.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct CertificateRevocationListEntry {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub trust_domain: String,
    pub certificate_id: String,
    pub serial_number: String,
    pub certificate_sha256: String,
    pub revoked_at: NaiveDateTime,
    pub reason: String,
}

/// A metadata-only CRL source snapshot for one active trust domain.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertificateRevocationListSnapshot {
    pub trust_domain_id: String,
    pub trust_domain: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub entries: Vec<CertificateRevocationListEntry>,
}

/// Stable validation failures for a metadata-only CRL source snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateRevocationListSnapshotError {
    SnapshotScopeInvalid(&'static str),
    SnapshotDomainInvalid,
    EntryScopeMismatch(&'static str),
    EntryDomainMismatch,
    EntryFieldInvalid(&'static str),
    DigestInvalid,
    EntryOrderInvalid,
    DuplicateEntryId,
    DuplicateSerial,
    Serialization,
}

impl fmt::Display for CertificateRevocationListSnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SnapshotScopeInvalid(field) => {
                write!(formatter, "private_ca_crl_snapshot_scope_invalid:{field}")
            }
            Self::SnapshotDomainInvalid => {
                formatter.write_str("private_ca_crl_snapshot_domain_invalid")
            }
            Self::EntryScopeMismatch(field) => {
                write!(
                    formatter,
                    "private_ca_crl_snapshot_entry_scope_mismatch:{field}"
                )
            }
            Self::EntryDomainMismatch => {
                formatter.write_str("private_ca_crl_snapshot_entry_domain_mismatch")
            }
            Self::EntryFieldInvalid(field) => {
                write!(formatter, "private_ca_crl_snapshot_entry_invalid:{field}")
            }
            Self::DigestInvalid => formatter.write_str("private_ca_crl_snapshot_digest_invalid"),
            Self::EntryOrderInvalid => {
                formatter.write_str("private_ca_crl_snapshot_entry_order_invalid")
            }
            Self::DuplicateEntryId => {
                formatter.write_str("private_ca_crl_snapshot_duplicate_entry_id")
            }
            Self::DuplicateSerial => {
                formatter.write_str("private_ca_crl_snapshot_duplicate_serial")
            }
            Self::Serialization => {
                formatter.write_str("private_ca_crl_snapshot_serialization_failed")
            }
        }
    }
}

impl Error for CertificateRevocationListSnapshotError {}

#[derive(Serialize)]
struct CanonicalCertificateRevocationListSnapshot<'a> {
    trust_domain_id: &'a str,
    trust_domain: &'a str,
    tenant_id: Option<&'a str>,
    organization_id: Option<&'a str>,
    entries: Vec<CanonicalCertificateRevocationListEntry<'a>>,
}

#[derive(Serialize)]
struct CanonicalCertificateRevocationListEntry<'a> {
    id: &'a str,
    tenant_id: Option<&'a str>,
    organization_id: Option<&'a str>,
    trust_domain_id: &'a str,
    trust_domain: &'a str,
    certificate_id: &'a str,
    serial_number: &'a str,
    certificate_sha256: &'a str,
    revoked_at: &'a NaiveDateTime,
    reason: &'a str,
}

impl CertificateRevocationListSnapshot {
    /// Build a snapshot and keep its entries in deterministic source order.
    pub fn new(
        trust_domain_id: String,
        trust_domain: String,
        tenant_id: Option<String>,
        organization_id: Option<String>,
        mut entries: Vec<CertificateRevocationListEntry>,
    ) -> Self {
        entries.sort_by(|left, right| {
            left.revoked_at
                .cmp(&right.revoked_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Self {
            trust_domain_id,
            trust_domain,
            tenant_id,
            organization_id,
            entries,
        }
    }

    /// Validate scope, metadata and deterministic source order before use.
    pub fn validate(&self) -> Result<(), CertificateRevocationListSnapshotError> {
        if self.trust_domain_id.trim().is_empty() {
            return Err(
                CertificateRevocationListSnapshotError::SnapshotScopeInvalid("trust_domain_id"),
            );
        }
        if self.trust_domain.trim().is_empty() {
            return Err(CertificateRevocationListSnapshotError::SnapshotDomainInvalid);
        }
        validate_optional_scope(
            self.tenant_id.as_deref(),
            "tenant_id",
            CertificateRevocationListSnapshotError::SnapshotScopeInvalid,
        )?;
        validate_optional_scope(
            self.organization_id.as_deref(),
            "organization_id",
            CertificateRevocationListSnapshotError::SnapshotScopeInvalid,
        )?;

        let mut previous = None;
        let mut ids = std::collections::BTreeSet::new();
        let mut serial_numbers = std::collections::BTreeSet::new();
        for entry in &self.entries {
            validate_entry_field(&entry.id, "id")?;
            validate_entry_field(&entry.certificate_id, "certificate_id")?;
            validate_entry_field(&entry.serial_number, "serial_number")?;
            validate_entry_field(&entry.trust_domain_id, "trust_domain_id")?;
            validate_entry_field(&entry.trust_domain, "trust_domain")?;
            validate_entry_field(&entry.reason, "reason")?;
            validate_optional_scope(
                entry.tenant_id.as_deref(),
                "tenant_id",
                CertificateRevocationListSnapshotError::EntryFieldInvalid,
            )?;
            validate_optional_scope(
                entry.organization_id.as_deref(),
                "organization_id",
                CertificateRevocationListSnapshotError::EntryFieldInvalid,
            )?;
            if entry.trust_domain_id != self.trust_domain_id {
                return Err(CertificateRevocationListSnapshotError::EntryScopeMismatch(
                    "trust_domain_id",
                ));
            }
            if entry.trust_domain != self.trust_domain {
                return Err(CertificateRevocationListSnapshotError::EntryDomainMismatch);
            }
            if entry.tenant_id != self.tenant_id {
                return Err(CertificateRevocationListSnapshotError::EntryScopeMismatch(
                    "tenant_id",
                ));
            }
            if entry.organization_id != self.organization_id {
                return Err(CertificateRevocationListSnapshotError::EntryScopeMismatch(
                    "organization_id",
                ));
            }
            if entry.certificate_sha256.len() != 64
                || !entry
                    .certificate_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(CertificateRevocationListSnapshotError::DigestInvalid);
            }
            if !ids.insert(entry.id.as_str()) {
                return Err(CertificateRevocationListSnapshotError::DuplicateEntryId);
            }
            if !serial_numbers.insert(entry.serial_number.as_str()) {
                return Err(CertificateRevocationListSnapshotError::DuplicateSerial);
            }
            if previous.is_some_and(|previous: &CertificateRevocationListEntry| {
                previous
                    .revoked_at
                    .cmp(&entry.revoked_at)
                    .then_with(|| previous.id.cmp(&entry.id))
                    .is_gt()
            }) {
                return Err(CertificateRevocationListSnapshotError::EntryOrderInvalid);
            }
            previous = Some(entry);
        }
        Ok(())
    }

    /// Return a deterministic SHA-256 fingerprint of validated metadata.
    ///
    /// The fingerprint is an integrity hint for this in-memory source
    /// snapshot. It is not a signature and does not publish or replace a CRL.
    pub fn canonical_sha256(&self) -> Result<String, CertificateRevocationListSnapshotError> {
        self.validate()?;
        let canonical = CanonicalCertificateRevocationListSnapshot {
            trust_domain_id: &self.trust_domain_id,
            trust_domain: &self.trust_domain,
            tenant_id: self.tenant_id.as_deref(),
            organization_id: self.organization_id.as_deref(),
            entries: self
                .entries
                .iter()
                .map(|entry| CanonicalCertificateRevocationListEntry {
                    id: &entry.id,
                    tenant_id: entry.tenant_id.as_deref(),
                    organization_id: entry.organization_id.as_deref(),
                    trust_domain_id: &entry.trust_domain_id,
                    trust_domain: &entry.trust_domain,
                    certificate_id: &entry.certificate_id,
                    serial_number: &entry.serial_number,
                    certificate_sha256: &entry.certificate_sha256,
                    revoked_at: &entry.revoked_at,
                    reason: &entry.reason,
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|_| CertificateRevocationListSnapshotError::Serialization)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

fn validate_entry_field(
    value: &str,
    field: &'static str,
) -> Result<(), CertificateRevocationListSnapshotError> {
    if value.trim().is_empty() {
        return Err(CertificateRevocationListSnapshotError::EntryFieldInvalid(
            field,
        ));
    }
    Ok(())
}

fn validate_optional_scope(
    value: Option<&str>,
    field: &'static str,
    invalid: fn(&'static str) -> CertificateRevocationListSnapshotError,
) -> Result<(), CertificateRevocationListSnapshotError> {
    if value.is_some_and(|value| value.trim().is_empty()) {
        return Err(invalid(field));
    }
    Ok(())
}

/// Short alias for callers that refer to the source as a CRL snapshot.
pub type CertificateRevocationList = CertificateRevocationListSnapshot;

#[derive(Clone, Copy)]
pub struct RevokeCertificateParams<'a> {
    pub certificate_id: &'a str,
    pub reason: &'a str,
}
