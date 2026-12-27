use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/accounts",
        "get",
        "listPlatformAccounts",
        "platform",
        "platform.accounts.read",
    ),
    (
        "/platform/accounts/{user_id}",
        "get",
        "getPlatformAccount",
        "platform",
        "platform.accounts.read",
    ),
    (
        "/platform/accounts/{user_id}/status",
        "put",
        "replacePlatformAccountStatus",
        "platform",
        "platform.accounts.write",
    ),
];

#[test]
fn account_status_write_requires_both_platform_permissions_and_preconditions() {
    let spec = specification();
    let read = &spec["paths"]["/platform/accounts/{user_id}"]["get"];
    let write = &spec["paths"]["/platform/accounts/{user_id}/status"]["put"];
    assert_eq!(
        write["x-additional-required-permissions"],
        json!(["platform.accounts.read"])
    );
    for operation in [read, write] {
        let response = resolve(&spec, &operation["responses"]["200"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            response["headers"]["ETag"]["schema"]["pattern"],
            r#"^"[0-9a-f]{64}"$"#
        );
        assert_eq!(
            response["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/PlatformAccount"
        );
    }
    let headers: Vec<_> = write["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| resolve(&spec, param))
        .collect();
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        let param = headers.iter().find(|param| param["name"] == name).unwrap();
        assert_eq!(param["required"], name != "X-Step-Up-Proof");
    }
    for status in [
        "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(write["responses"].get(status).is_some(), "{status}");
    }
    let conflict = resolve(&spec, &write["responses"]["409"]);
    for code in [
        "self_disable_forbidden",
        "last_admin",
        "last_platform_admin",
        "invalid_transition",
        "idempotency_conflict",
    ] {
        assert!(
            conflict["content"]["application/json"]["examples"]
                .as_object()
                .unwrap()
                .values()
                .any(|example| example["value"]["code"] == code),
            "{code}"
        );
    }
}

#[test]
fn account_status_write_accepts_only_the_two_statuses() {
    let spec = specification();
    let write = &spec["paths"]["/platform/accounts/{user_id}/status"]["put"];
    assert_eq!(write["requestBody"]["required"], true);
    let schema = &write["requestBody"]["content"]["application/json"]["schema"];
    for valid in [json!({"status":"active"}), json!({"status":"disabled"})] {
        assert!(matches_schema(&spec, schema, &valid));
    }
    for invalid in [
        json!({}),
        json!({"status":"suspended"}),
        json!({"status":true}),
        json!({"status":"disabled","organization_id":"org-1"}),
    ] {
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    for name in ["Session", "SelectedSession"] {
        let schema =
            &spec["components"]["schemas"][name]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            schema,
            &json!("platform.accounts.write")
        ));
        assert!(!matches_schema(
            &spec,
            schema,
            &json!("organization.accounts.write")
        ));
    }
}

#[test]
fn account_status_audit_actions_are_visible_in_platform_reports() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    assert!(matches_schema(
        &spec,
        &schemas["DashboardModule"],
        &json!("accounts")
    ));
    assert_eq!(
        schemas["DashboardModules"]["properties"]["top"]["maxItems"],
        5
    );
    for action in ["account.enable", "account.disable"] {
        let event = json!({
            "id": "event-1", "action": action, "module": "accounts",
            "result": "success", "occurred_at": "2026-12-27T12:00:00Z"
        });
        assert!(matches_schema(
            &spec,
            &schemas["DashboardInsightEvent"],
            &event
        ));
        let activity = json!({
            "id": "event-1", "action": action, "result": "success",
            "target_type": "account", "target_id": "user-1",
            "occurred_at": "2026-12-27T12:00:00Z", "operation_id": "operation-12345678"
        });
        assert!(matches_schema(
            &spec,
            &schemas["WorkbenchActivity"],
            &activity
        ));
        assert!(!matches_schema(
            &spec,
            &schemas["OrganizationWorkbenchActivity"],
            &activity
        ));
        assert!(!matches_schema(
            &spec,
            &schemas["OrganizationDashboardInsightEvent"],
            &event
        ));
        assert!(matches_schema(
            &spec,
            &schemas["OrganizationDashboardInsightEvent"],
            &json!({
                "id": "event-2", "action": "dictionary.create", "module": "dictionaries",
                "result": "success", "occurred_at": "2026-12-27T12:00:00Z"
            })
        ));
        assert!(!matches_schema(
            &spec,
            &schemas["OrganizationDashboardModules"],
            &json!({
                "total": 1, "top": [{ "module": "accounts", "count": 1 }]
            })
        ));
        assert!(matches_schema(
            &spec,
            &schemas["OrganizationDashboardModules"],
            &json!({
                "total": 1, "top": [{ "module": "dictionaries", "count": 1 }]
            })
        ));
        let mut audit = activity;
        audit["actor_id"] = json!("actor-1");
        audit["request_id"] = json!("request-1");
        assert!(matches_schema(
            &spec,
            &schemas["PlatformAuditEvent"],
            &audit
        ));
    }
}
