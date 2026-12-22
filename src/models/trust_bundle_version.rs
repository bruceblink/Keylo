use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::FromRow;

pub const TRUST_BUNDLE_STATUS_STAGED: &str = "staged";
pub const TRUST_BUNDLE_STATUS_ACTIVE: &str = "active";
pub const TRUST_BUNDLE_STATUS_RETIRED: &str = "retired";
pub const TRUST_BUNDLE_STATUS_REVOKED: &str = "revoked";

/// Versioned trust-bundle metadata. The row stores a digest and lifecycle
/// state only; it never contains certificate material or a private key.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct TrustBundleVersion {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain: String,
    pub version: i64,
    pub bundle_sha256: String,
    pub certificate_count: i32,
    pub status: String,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
    pub activated_at: Option<NaiveDateTime>,
    pub retired_at: Option<NaiveDateTime>,
    pub revoked_at: Option<NaiveDateTime>,
    pub revoke_reason: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// Input for creating one staged trust-bundle metadata row.
pub struct CreateTrustBundleVersionParams<'a> {
    pub organization_id: Option<&'a str>,
    pub trust_domain: &'a str,
    pub version: i64,
    pub bundle_sha256: &'a str,
    pub certificate_count: i32,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}
