//! Login statistics expose counts only and separate platform and organization scopes.

use super::{matches_schema, specification};
use serde_json::json;

#[test]
fn login_statistics_are_scoped_and_do_not_expose_identity() {
    let spec = specification();
    for (path, scope, permission, schema_name) in [
        (
            "/platform/dashboard/login-statistics",
            "platform",
            "platform.login_statistics.read",
            "PlatformLoginStatistics",
        ),
        (
            "/organizations/{organization_id}/dashboard/login-statistics",
            "organization",
            "organization.login_statistics.read",
            "OrganizationLoginStatistics",
        ),
    ] {
        let operation = &spec["paths"][path]["get"];
        assert_eq!(operation["x-access-scope"], scope);
        assert_eq!(operation["x-required-permission"], permission);
        assert_eq!(
            operation["parameters"][0]["schema"]["enum"],
            json!(["7d", "30d", "13w"])
        );
        assert_eq!(operation["parameters"][0]["schema"]["default"], "30d");
        let schema = &spec["components"]["schemas"][schema_name];
        let mut value = json!({
            "scope": scope, "range": "7d", "basis": "recorded_console_login_attempts",
            "coverage": "unknown", "observed_at": "2026-12-27T12:00:00Z",
            "window_start": "2026-12-20T12:00:00Z", "previous_start": "2026-12-13T12:00:00Z",
            "current": null, "previous": null
        });
        if scope == "organization" {
            value["organization_id"] = json!("org");
        }
        assert!(matches_schema(&spec, schema, &value));
        value["current"] = if scope == "platform" {
            json!({"attempts": 2, "successful": 1, "failed": 1, "locked": 0,
                "unavailable": 0, "success_rate": 0.5, "distinct_users": 1,
                "devices": {"desktop": 1, "mobile": 0, "tablet": 0, "unknown": 0}})
        } else {
            json!({"successful": 1, "distinct_users": 1,
                "devices": {"desktop": 1, "mobile": 0, "tablet": 0, "unknown": 0}})
        };
        assert!(matches_schema(&spec, schema, &value));
        value["current"]["user_id"] = json!("private");
        assert!(!matches_schema(&spec, schema, &value));
    }
}
