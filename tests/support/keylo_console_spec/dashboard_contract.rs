//! Dashboard response contracts and privacy boundaries.

use super::{matches_schema, specification};

#[test]
fn dashboard_insights_contract_is_scoped_and_private() {
    let spec = specification();
    for (path, permission, scope, schema_name) in [
        (
            "/platform/dashboard/insights",
            "platform.audit.read",
            "platform",
            "PlatformDashboardInsights",
        ),
        (
            "/organizations/{organization_id}/dashboard/insights",
            "organization.audit.read",
            "organization",
            "OrganizationDashboardInsights",
        ),
    ] {
        let operation = &spec["paths"][path]["get"];
        assert_eq!(operation["x-required-permission"], permission);
        assert_eq!(operation["x-access-scope"], scope);
        assert_eq!(
            operation["parameters"][0]["schema"]["enum"],
            serde_json::json!(["7d", "30d", "13w"])
        );
        assert_eq!(operation["parameters"][0]["schema"]["default"], "30d");
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            format!("#/components/schemas/{schema_name}")
        );
        let schema = &spec["components"]["schemas"][schema_name];
        let mut value = serde_json::json!({
            "scope": scope, "range": "7d", "status": "available", "basis": "recorded_audit_events",
            "coverage": "unknown", "observed_at": "2026-12-27T12:00:00Z",
            "window_start": "2026-12-20T12:00:00Z", "previous_start": "2026-12-13T12:00:00Z",
            "management_users": {"current": 1, "previous": 0},
            "modules": {"total": 1, "top": [{"module": "dictionaries", "count": 1}]},
            "recent": [{"id": "event", "action": "dictionary.create", "module": "dictionaries",
                "result": "success", "occurred_at": "2026-12-27T11:00:00Z"}]
        });
        if scope == "organization" {
            value["organization_id"] = serde_json::json!("org");
        }
        assert!(matches_schema(&spec, schema, &value));
        value["recent"][0]["actor_id"] = serde_json::json!("private");
        assert!(!matches_schema(&spec, schema, &value));
        value["recent"][0]
            .as_object_mut()
            .unwrap()
            .remove("actor_id");
        value["recent"][0]["action"] = serde_json::json!("unknown.action");
        assert!(!matches_schema(&spec, schema, &value));
    }
}

#[test]
fn dashboard_contract_has_bounded_ranges_and_no_user_details() {
    let spec = specification();
    let operation = &spec["paths"]["/organizations/{organization_id}/dashboard/metrics"]["get"];
    assert_eq!(
        operation["x-required-permission"],
        "organization.audit.read"
    );
    assert_eq!(
        operation["parameters"][0]["schema"]["enum"],
        serde_json::json!(["7d", "30d", "13w"])
    );
    assert_eq!(operation["parameters"][0]["schema"]["default"], "30d");
    let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        schema["$ref"],
        "#/components/schemas/OrganizationDashboardMetrics"
    );
    let counts = &spec["components"]["schemas"]["DashboardAuditCounts"];
    let mut value =
        serde_json::json!({"total": 0, "success": 0, "failed": 0, "denied": 0, "system": 0});
    assert!(matches_schema(&spec, counts, &value));
    value["actor_id"] = serde_json::json!("private");
    assert!(!matches_schema(&spec, counts, &value));
}

#[test]
fn platform_dashboard_contract_excludes_organization_and_actor_details() {
    let spec = specification();
    let operation = &spec["paths"]["/platform/dashboard/metrics"]["get"];
    assert_eq!(operation["x-required-permission"], "platform.audit.read");
    assert_eq!(operation["x-access-scope"], "platform");
    assert_eq!(
        operation["parameters"][0]["schema"]["enum"],
        serde_json::json!(["7d", "30d", "13w"])
    );
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/PlatformDashboardMetrics"
    );
    let schema = &spec["components"]["schemas"]["PlatformDashboardMetrics"];
    let mut value = serde_json::json!({
        "scope": "platform", "range": "7d", "status": "available",
        "basis": "recorded_audit_events", "coverage": "unknown",
        "observed_at": "2026-12-27T12:00:00Z", "window_start": "2026-12-20T12:00:00Z",
        "previous_start": "2026-12-13T12:00:00Z",
        "current": {"total": 0, "success": 0, "failed": 0, "denied": 0, "system": 0},
        "previous": {"total": 0, "success": 0, "failed": 0, "denied": 0, "system": 0},
        "buckets": (0..7).map(|_| serde_json::json!({
            "start": "2026-12-20T12:00:00Z", "end": "2026-12-21T12:00:00Z",
            "current": {"total": 0, "success": 0, "failed": 0, "denied": 0, "system": 0},
            "previous": {"total": 0, "success": 0, "failed": 0, "denied": 0, "system": 0}
        })).collect::<Vec<_>>()
    });
    assert!(matches_schema(&spec, schema, &value));
    value["organization_id"] = serde_json::json!("private");
    assert!(!matches_schema(&spec, schema, &value));
}
