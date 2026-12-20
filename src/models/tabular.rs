use serde::Deserialize;

/// Bounded CSV payload used by the Excel-compatible user import/export API.
/// The API deliberately exposes only non-secret user fields.
#[derive(Debug, Deserialize)]
pub struct TabularUserImportRequest {
    /// Standard RFC 4648 Base64 without a data URL prefix.
    pub content_base64: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabularUserRow {
    pub id: String,
    pub username: String,
    pub email: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TabularUserImportSummary {
    pub format: &'static str,
    pub dry_run: bool,
    pub total: usize,
    pub updated: usize,
}

use serde::Serialize;

pub const TABULAR_USER_FORMAT: &str = "csv_excel_compatible";
pub const MAX_TABULAR_USER_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_TABULAR_USER_ROWS: usize = 10_000;
pub const TABULAR_USER_HEADER: [&str; 4] = ["id", "username", "email", "active"];
