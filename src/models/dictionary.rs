use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Status values accepted by the platform-global dictionary lifecycle.
pub const DICTIONARY_STATUS_ACTIVE: &str = "active";
pub const DICTIONARY_STATUS_DISABLED: &str = "disabled";
pub const DICTIONARY_STATUS_ARCHIVED: &str = "archived";
pub const DICTIONARY_STATUS_DELETED: &str = "deleted";

pub fn is_valid_dictionary_status(status: &str) -> bool {
    matches!(
        status,
        DICTIONARY_STATUS_ACTIVE
            | DICTIONARY_STATUS_DISABLED
            | DICTIONARY_STATUS_ARCHIVED
            | DICTIONARY_STATUS_DELETED
    )
}

/// One platform-global dictionary type.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct DictionaryType {
    pub id: String,
    pub code: String,
    pub name: String,
    pub label: String,
    pub status: String,
    pub enabled: bool,
    pub remark: Option<String>,
    pub deleted: bool,
    pub version: i64,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// One value owned by a platform-global dictionary type.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct DictionaryData {
    pub id: String,
    pub dictionary_type_id: String,
    pub code: String,
    pub name: String,
    pub label: String,
    #[serde(rename = "value", alias = "string_value")]
    pub value: String,
    pub sort_order: i32,
    pub is_default: bool,
    pub enabled: bool,
    pub status: String,
    pub remark: Option<String>,
    pub deleted: bool,
    pub version: i64,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Default)]
pub struct DictionaryTypeListQuery {
    pub code: Option<String>,
    pub name: Option<String>,
    pub status: Option<String>,
    pub enabled: Option<bool>,
    pub include_deleted: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDictionaryTypeRequest {
    pub code: String,
    pub name: String,
    pub label: Option<String>,
    pub status: Option<String>,
    pub enabled: Option<bool>,
    pub remark: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateDictionaryTypeRequest {
    pub code: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    pub status: Option<String>,
    pub enabled: Option<bool>,
    pub remark: Option<Option<String>>,
    pub version: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
pub struct DictionaryDataListQuery {
    #[serde(alias = "type_id")]
    pub dictionary_type_id: Option<String>,
    pub type_code: Option<String>,
    pub code: Option<String>,
    pub label: Option<String>,
    #[serde(alias = "string_value")]
    pub value: Option<String>,
    pub status: Option<String>,
    pub enabled: Option<bool>,
    pub include_deleted: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDictionaryDataRequest {
    #[serde(alias = "type_id")]
    pub dictionary_type_id: String,
    pub code: Option<String>,
    pub name: Option<String>,
    pub label: String,
    #[serde(alias = "string_value")]
    pub value: String,
    pub sort_order: Option<i32>,
    #[serde(alias = "default")]
    pub is_default: Option<bool>,
    pub enabled: Option<bool>,
    pub status: Option<String>,
    pub remark: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateDictionaryDataRequest {
    pub code: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    #[serde(alias = "string_value")]
    pub value: Option<String>,
    pub sort_order: Option<i32>,
    #[serde(alias = "default")]
    pub is_default: Option<bool>,
    pub enabled: Option<bool>,
    pub status: Option<String>,
    pub remark: Option<Option<String>>,
    pub version: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_status_values_are_closed() {
        assert!(is_valid_dictionary_status(DICTIONARY_STATUS_ACTIVE));
        assert!(is_valid_dictionary_status(DICTIONARY_STATUS_DISABLED));
        assert!(is_valid_dictionary_status(DICTIONARY_STATUS_ARCHIVED));
        assert!(is_valid_dictionary_status(DICTIONARY_STATUS_DELETED));
        assert!(!is_valid_dictionary_status("unknown"));
    }
}
