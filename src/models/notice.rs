use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

pub const NOTICE_STATUS_DRAFT: &str = "draft";
pub const NOTICE_STATUS_PUBLISHED: &str = "published";
pub const NOTICE_STATUS_ARCHIVED: &str = "archived";

pub fn is_valid_notice_status(status: &str) -> bool {
    matches!(
        status,
        NOTICE_STATUS_DRAFT | NOTICE_STATUS_PUBLISHED | NOTICE_STATUS_ARCHIVED
    )
}

/// One platform-global announcement.  `deleted_at` is a soft-delete marker;
/// it is separate from the visible lifecycle status so the original state is
/// preserved in audit and migration evidence.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct Notice {
    pub id: String,
    pub title: String,
    pub content: String,
    pub status: String,
    pub publish_at: Option<NaiveDateTime>,
    pub created_by: Option<String>,
    pub updated_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub version: i64,
    pub deleted_at: Option<NaiveDateTime>,
}

#[derive(Debug, Deserialize, Default)]
pub struct NoticeListQuery {
    pub title: Option<String>,
    pub status: Option<String>,
    pub include_deleted: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateNoticeRequest {
    pub title: String,
    pub content: String,
    pub publish_at: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateNoticeRequest {
    pub title: Option<String>,
    pub content: Option<String>,
    pub publish_at: Option<Option<String>>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
pub struct PublishNoticeRequest {
    pub publish_at: Option<String>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UserNotificationListQuery {
    pub unread_only: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Notification response joins the current public announcement content.  It
/// does not contain configuration, credentials, or any internal user data.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct UserNotification {
    pub notice_id: String,
    pub user_id: String,
    pub title: String,
    pub content: String,
    pub status: String,
    pub publish_at: Option<NaiveDateTime>,
    pub read_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_status_values_are_closed() {
        assert!(is_valid_notice_status(NOTICE_STATUS_DRAFT));
        assert!(is_valid_notice_status(NOTICE_STATUS_PUBLISHED));
        assert!(is_valid_notice_status(NOTICE_STATUS_ARCHIVED));
        assert!(!is_valid_notice_status("deleted"));
    }
}
