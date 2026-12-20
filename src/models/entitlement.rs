use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

pub const ENTITLEMENT_STATUS_ACTIVE: &str = "active";
pub const ENTITLEMENT_STATUS_DISABLED: &str = "disabled";
pub const ENTITLEMENT_STATUS_EXPIRED: &str = "expired";

pub fn is_valid_entitlement_status(status: &str) -> bool {
    matches!(
        status,
        ENTITLEMENT_STATUS_ACTIVE | ENTITLEMENT_STATUS_DISABLED | ENTITLEMENT_STATUS_EXPIRED
    )
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct TenantEntitlement {
    pub id: String,
    pub tenant_id: String,
    pub entitlement_key: String,
    pub status: String,
    pub expires_at: Option<NaiveDateTime>,
    pub created_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantEntitlementRequest {
    pub tenant_id: String,
    pub entitlement_key: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantEntitlementForOrganizationRequest {
    pub entitlement_key: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantEntitlementRequest {
    pub status: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TenantEntitlementListQuery {
    pub tenant_id: Option<String>,
    pub status: Option<String>,
}
