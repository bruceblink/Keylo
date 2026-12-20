use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// One organization-scoped post inside a Tenant.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Post {
    pub id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub code: String,
    pub name: String,
    pub active: bool,
    pub sort_order: i32,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
pub struct PostListQuery {
    pub active: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePostRequest {
    pub code: String,
    pub name: String,
    pub sort_order: Option<i32>,
}

/// Update only mutable post metadata. Deactivation is a separate lifecycle
/// operation so the stable post ID, code, and audit history remain intact.
#[derive(Debug, Deserialize)]
pub struct UpdatePostRequest {
    pub code: Option<String>,
    pub name: Option<String>,
    pub sort_order: Option<i32>,
}
