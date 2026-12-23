use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::FromRow;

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
}

/// Short alias for callers that refer to the source as a CRL snapshot.
pub type CertificateRevocationList = CertificateRevocationListSnapshot;

#[derive(Clone, Copy)]
pub struct RevokeCertificateParams<'a> {
    pub certificate_id: &'a str,
    pub reason: &'a str,
}
