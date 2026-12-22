use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::FromRow;

pub const MACHINE_CERTIFICATE_STATUS_ACTIVE: &str = "active";
pub const MACHINE_CERTIFICATE_STATUS_REVOKED: &str = "revoked";
pub const MACHINE_CERTIFICATE_STATUS_DISABLED: &str = "disabled";

/// Persisted certificate credential metadata for a stable device/service Principal.
/// The certificate fingerprint is a rotatable credential and never a Principal ID.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct MachineCertificateBinding {
    pub id: String,
    pub principal_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain: String,
    pub workload_path: String,
    pub uri_san: String,
    pub certificate_sha256: String,
    pub status: String,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
    pub revoked_at: Option<NaiveDateTime>,
    pub revoke_reason: Option<String>,
    pub disabled_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// Input for creating one certificate credential binding.
pub struct CreateMachineCertificateBindingParams<'a> {
    pub principal_id: &'a str,
    pub organization_id: Option<&'a str>,
    pub trust_domain: &'a str,
    pub workload_path: &'a str,
    /// Canonical URI returned by `SpiffeUriSanCandidate::canonical_uri`.
    pub uri_san: &'a str,
    pub certificate_sha256: &'a str,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}
