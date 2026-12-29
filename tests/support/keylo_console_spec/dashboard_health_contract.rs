//! 健康诊断返回范围内的健康状态和收件计数。

use super::{matches_schema, specification};
use serde_json::json;

#[test]
fn health_operations_have_distinct_scopes_permissions_and_no_period() {
    let spec = specification();
    for (path, id, scope, permission) in [
        (
            "/organizations/{organization_id}/dashboard/health",
            "getOrganizationDashboardHealth",
            "organization",
            "organization.members.read",
        ),
        (
            "/platform/dashboard/health",
            "getPlatformDashboardHealth",
            "platform",
            "platform.audit.read",
        ),
    ] {
        let operation = &spec["paths"][path]["get"];
        assert_eq!(operation["operationId"], id);
        assert_eq!(operation["x-access-scope"], scope);
        assert_eq!(operation["x-required-permission"], permission);
        assert!(operation.get("parameters").is_none());
        for status in ["200", "400", "401", "403", "404", "429", "503"] {
            assert!(operation["responses"].get(status).is_some());
        }
    }
}

#[test]
fn organization_health_exposes_only_current_member_counts() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["OrganizationDashboardHealth"];
    let mut value = json!({
        "scope": "organization", "organization_id": "org-1",
        "observed_at": "2026-12-27T12:00:00Z",
        "members": {"active": 2, "total": 4, "activation_rate": 0.5},
        "notification_reach": "unavailable", "webhook_delivery": "unavailable"
    });
    assert!(matches_schema(&spec, schema, &value));
    value["members"] = json!({"active": 0, "total": 0, "activation_rate": null});
    assert!(matches_schema(&spec, schema, &value));
    for (field, invalid) in [
        ("active", json!(-1)),
        ("total", json!(1.5)),
        ("activation_rate", json!(-0.1)),
        ("activation_rate", json!(1.1)),
    ] {
        let mut invalid_value = value.clone();
        invalid_value["members"][field] = invalid;
        assert!(!matches_schema(&spec, schema, &invalid_value));
    }
    value["members"]["user_id"] = json!("private");
    assert!(!matches_schema(&spec, schema, &value));
    value["members"].as_object_mut().unwrap().remove("user_id");
    value["notification_reach"] = json!(1);
    assert!(!matches_schema(&spec, schema, &value));
    value["notification_reach"] = json!({
        "basis": "inbox_recipient_records", "window_start": "2026-12-20T12:00:00Z",
        "recorded_publications": 2, "recipient_records": 5
    });
    assert!(matches_schema(&spec, schema, &value));
    value["notification_reach"]["recipient_records"] = json!(-1);
    assert!(!matches_schema(&spec, schema, &value));
    value["notification_reach"]["recipient_records"] = json!(5);
    value["notification_reach"]["recipient_ids"] = json!(["private"]);
    assert!(!matches_schema(&spec, schema, &value));
}

#[test]
fn platform_health_distinguishes_disabled_and_failed_cache() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["PlatformDashboardHealth"];
    let mut value = json!({
        "scope": "platform", "observed_at": "2026-12-27T12:00:00Z",
        "database": "ready", "cache": "ready",
        "notification_reach": "unavailable", "webhook_delivery": "unavailable"
    });
    for state in ["ready", "not_ready", "disabled"] {
        value["cache"] = json!(state);
        assert!(matches_schema(&spec, schema, &value));
    }
    value["cache"] = json!("unknown");
    assert!(!matches_schema(&spec, schema, &value));
    value["cache"] = json!("ready");
    value["database"] = json!("not_ready");
    assert!(!matches_schema(&spec, schema, &value));
    value["database"] = json!("ready");
    value["connection_url"] = json!("private");
    assert!(!matches_schema(&spec, schema, &value));
}
