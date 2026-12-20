use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

pub const APPLICATION_STATUS_ACTIVE: &str = "active";
pub const APPLICATION_STATUS_DISABLED: &str = "disabled";
pub const APPLICATION_STATUS_ARCHIVED: &str = "archived";

pub fn is_valid_application_kind(kind: &str) -> bool {
    matches!(kind, "web" | "api" | "worker")
}

pub fn is_valid_application_status(status: &str) -> bool {
    matches!(
        status,
        APPLICATION_STATUS_ACTIVE | APPLICATION_STATUS_DISABLED | APPLICATION_STATUS_ARCHIVED
    )
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct Application {
    pub id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub contact_email: Option<String>,
    pub api_base_url: Option<String>,
    pub status: String,
    pub created_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApplicationRequest {
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub contact_email: Option<String>,
    pub api_base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateApplicationRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub kind: Option<String>,
    pub contact_email: Option<String>,
    pub api_base_url: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApplicationListQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_kind_and_status_are_closed_sets() {
        assert!(is_valid_application_kind("web"));
        assert!(is_valid_application_kind("api"));
        assert!(is_valid_application_kind("worker"));
        assert!(!is_valid_application_kind("realm"));
        assert!(is_valid_application_status(APPLICATION_STATUS_ACTIVE));
        assert!(is_valid_application_status(APPLICATION_STATUS_DISABLED));
        assert!(is_valid_application_status(APPLICATION_STATUS_ARCHIVED));
        assert!(!is_valid_application_status("deleted"));
    }
}
