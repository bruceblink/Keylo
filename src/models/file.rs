use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Maximum content accepted by the API.  PostgreSQL stores the bytes so the
/// database backup also contains the complete imported/exported object.
pub const MAX_PLATFORM_FILE_BYTES: usize = 50 * 1024 * 1024;

/// One platform-global file object.  Content is deliberately excluded from
/// this metadata model and is returned only by the download endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct PlatformFile {
    pub id: String,
    pub file_name: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub status: String,
    pub created_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub deleted_at: Option<NaiveDateTime>,
}

#[derive(Debug, Deserialize, Default)]
pub struct PlatformFileListQuery {
    pub file_name: Option<String>,
    pub content_type: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// JSON upload contract.  `content_base64` uses the standard RFC 4648
/// alphabet without a data-URL prefix.
#[derive(Debug, Deserialize)]
pub struct CreatePlatformFileRequest {
    pub file_name: String,
    pub content_type: String,
    pub content_base64: String,
}

#[cfg(test)]
mod tests {
    use super::MAX_PLATFORM_FILE_BYTES;

    #[test]
    fn file_limit_matches_database_constraint() {
        assert_eq!(MAX_PLATFORM_FILE_BYTES, 50 * 1024 * 1024);
    }
}
