use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// One platform-global configuration entry.
///
/// Sensitive entries never expose their value.  The database layer maps a
/// sensitive value to `None` before this model reaches an API response or the
/// process-local cache.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq)]
pub struct ConfigEntry {
    pub key: String,
    pub name: String,
    pub value: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub mutable: bool,
    pub sensitive: bool,
    pub secret_ref: Option<String>,
    pub allowed_values: serde_json::Value,
    pub version: i64,
    pub created_by: Option<String>,
    pub updated_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub deleted_at: Option<NaiveDateTime>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ConfigEntryListQuery {
    pub key: Option<String>,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub sensitive: Option<bool>,
    pub include_deleted: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateConfigEntryRequest {
    pub key: String,
    pub name: String,
    pub value: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    pub mutable: Option<bool>,
    pub sensitive: Option<bool>,
    pub secret_ref: Option<String>,
    pub allowed_values: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateConfigEntryRequest {
    pub name: Option<String>,
    pub value: Option<String>,
    pub description: Option<Option<String>>,
    pub enabled: Option<bool>,
    pub mutable: Option<bool>,
    pub sensitive: Option<bool>,
    pub secret_ref: Option<String>,
    pub allowed_values: Option<Vec<String>>,
    pub expected_version: Option<i64>,
}
