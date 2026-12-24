use chrono::NaiveDateTime;
use serde::Serialize;
use serde_json::Value;
use sqlx::FromRow;

pub const PRIVATE_ACME_ORDER_STATUS_PENDING: &str = "pending";
pub const PRIVATE_ACME_ORDER_STATUS_READY: &str = "ready";
pub const PRIVATE_ACME_ORDER_STATUS_INVALID: &str = "invalid";
pub const PRIVATE_ACME_ORDER_STATUS_VALID: &str = "valid";
pub const PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING: &str = "pending";
pub const PRIVATE_ACME_AUTHORIZATION_STATUS_VALID: &str = "valid";
pub const PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID: &str = "invalid";
pub const PRIVATE_ACME_AUTHORIZATION_STATUS_EXPIRED: &str = "expired";

/// One explicit, time-bounded DNS permission for an ACME account.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeDnsGrant {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub dns_name: String,
    pub approval_reference: String,
    pub approved_by: String,
    pub approved_at: NaiveDateTime,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct CreatePrivateAcmeDnsGrantParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub profile_id: &'a str,
    pub profile_version: i64,
    pub issuer_provider_id: &'a str,
    pub dns_name: &'a str,
    pub approval_reference: &'a str,
    pub approved_by: &'a str,
    pub expires_at: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeOrder {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub request_digest: String,
    pub idempotency_key: String,
    pub names_snapshot: Value,
    pub status: String,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeOrderName {
    pub order_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub grant_id: String,
    pub dns_name: String,
    pub authorization_status: String,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrivateAcmeOrderSnapshot {
    pub order: PrivateAcmeOrder,
    pub names: Vec<PrivateAcmeOrderName>,
}

/// Durable admission metadata for one ACME finalize request.
///
/// This record contains hashes and scope identifiers only. It does not prove
/// that a signer ran or that a certificate was issued.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeFinalizeAdmission {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub order_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub request_sha256: String,
    pub public_key_sha256: String,
    pub created_at: NaiveDateTime,
}

/// Public certificate chain committed after issuer, CSR and signer receipt checks.
#[derive(Debug, Clone, sqlx::FromRow, PartialEq, Eq)]
pub struct PrivateAcmeCertificate {
    pub admission_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub order_id: String,
    pub issuer_provider_id: String,
    pub attempt: i64,
    pub request_sha256: String,
    pub public_key_sha256: String,
    pub policy_sha256: String,
    pub issuer_root_sha256: String,
    pub certificate_sha256: String,
    pub serial_number: String,
    pub chain_pem: String,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

/// Durable revocation metadata bound to one verified ACME certificate.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeCertificateRevocation {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub order_id: String,
    pub admission_id: String,
    pub issuer_provider_id: String,
    pub issuer_root_sha256: String,
    pub certificate_sha256: String,
    pub serial_number: String,
    pub reason: String,
    pub revoked_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
}

/// Server-derived metadata for one verified ACME certificate artifact.
#[derive(Clone, Copy)]
pub struct RecordPrivateAcmeCertificateParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub order_id: &'a str,
    pub admission_id: &'a str,
    pub attempt: i64,
    pub issuer_provider_id: &'a str,
    pub request_sha256: &'a str,
    pub public_key_sha256: &'a str,
    pub policy_sha256: &'a str,
    pub issuer_root_sha256: &'a str,
    pub certificate_sha256: &'a str,
    pub serial_number: &'a str,
    pub chain_pem: &'a str,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

#[derive(Clone, Copy)]
pub struct RecordPrivateAcmeCertificateRevocationParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub certificate_sha256: &'a str,
    pub serial_number: &'a str,
    pub reason: &'a str,
}

#[derive(Clone, Copy)]
pub struct PrivateAcmeRequestedName<'a> {
    pub dns_name: &'a str,
    pub grant_id: &'a str,
}

#[derive(Clone, Copy)]
pub struct CreatePrivateAcmeOrderParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub idempotency_key: &'a str,
    pub names: &'a [PrivateAcmeRequestedName<'a>],
}

/// Client-visible order input. Grant and issuer identifiers stay server-selected.
#[derive(Clone, Copy)]
pub struct CreatePrivateAcmeProtocolOrderParams<'a> {
    pub trust_domain_id: &'a str,
    pub account_id: &'a str,
    pub dns_names: &'a [String],
}

/// Result accepted from a completed DNS control check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateAcmeAuthorizationOutcome {
    Valid,
    Invalid,
}
