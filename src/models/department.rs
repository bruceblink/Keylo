use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// One department owned by an Organization inside a Tenant.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Department {
    pub id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub code: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub active: bool,
    pub sort_order: i32,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
pub struct DepartmentListQuery {
    pub active: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDepartmentRequest {
    pub code: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub sort_order: Option<i32>,
}

/// `parent_id` is an optional optional so callers can explicitly clear a
/// parent while omitting it preserves the current parent during an update.
#[derive(Debug, Deserialize)]
pub struct UpdateDepartmentRequest {
    pub code: Option<String>,
    pub name: Option<String>,
    pub parent_id: Option<Option<String>>,
    pub sort_order: Option<i32>,
}
