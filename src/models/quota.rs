use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

pub const QUOTA_STATUS_ACTIVE: &str = "active";
pub const QUOTA_STATUS_DISABLED: &str = "disabled";
pub const QUOTA_STATUS_EXPIRED: &str = "expired";

pub fn is_valid_quota_status(status: &str) -> bool {
    matches!(
        status,
        QUOTA_STATUS_ACTIVE | QUOTA_STATUS_DISABLED | QUOTA_STATUS_EXPIRED
    )
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct TenantQuota {
    pub id: String,
    pub tenant_id: String,
    pub quota_key: String,
    pub limit_value: i64,
    pub used_value: i64,
    pub status: String,
    pub expires_at: Option<NaiveDateTime>,
    pub created_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantQuotaRequest {
    pub tenant_id: String,
    pub quota_key: String,
    pub limit_value: i64,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantQuotaForOrganizationRequest {
    pub quota_key: String,
    pub limit_value: i64,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantQuotaRequest {
    pub limit_value: Option<i64>,
    pub status: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaOperationRequest {
    pub amount: i64,
}

#[derive(Debug, Deserialize)]
pub struct TenantQuotaListQuery {
    pub tenant_id: Option<String>,
    pub status: Option<String>,
}
