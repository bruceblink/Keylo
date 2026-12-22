use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::FromRow;

pub const MACHINE_CERTIFICATE_APPLICATION_STATUS_ACTIVE: &str = "active";
pub const MACHINE_CERTIFICATE_APPLICATION_STATUS_REVOKED: &str = "revoked";
pub const MACHINE_CERTIFICATE_APPLICATION_STATUS_DISABLED: &str = "disabled";

/// One independent application constraint for a machine certificate binding.
/// The relation stores no certificate secret. It only limits accepted scopes
/// and audiences for one application.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct MachineCertificateApplicationConstraint {
    pub id: String,
    pub machine_certificate_binding_id: String,
    pub application_id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub status: String,
    pub revoked_at: Option<NaiveDateTime>,
    pub revoke_reason: Option<String>,
    pub disabled_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// Input for creating one active application constraint.
pub struct CreateMachineCertificateApplicationConstraintParams<'a> {
    pub machine_certificate_binding_id: &'a str,
    pub application_id: &'a str,
    pub organization_id: &'a str,
    pub allowed_scopes: &'a [String],
    pub allowed_audiences: &'a [String],
}

/// Stable identity metadata returned after a complete certificate and
/// application constraint match. No certificate or service secret is exposed.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct ResolvedMachineCertificateApplicationIdentity {
    pub principal_id: String,
    pub principal_type: String,
    pub principal_subject: String,
    pub principal_display_name: String,
    pub machine_certificate_binding_id: String,
    pub application_id: String,
    pub application_slug: String,
    pub application_name: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub constraint_id: String,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
}
