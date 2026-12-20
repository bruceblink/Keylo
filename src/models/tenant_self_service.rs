use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Tenant profile returned to a verified member.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct TenantSelfServiceProfile {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// Fields that a Tenant owner or admin may update.
/// Tenant identity, lifecycle status, billing and quota fields are excluded.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantSelfServiceUpdateRequest {
    pub name: String,
}
