use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/workload-identities/{binding_id}",
        "get",
        "getPlatformWorkloadIdentity",
        "platform",
        "platform.workload_identities.read",
    ),
    (
        "/platform/workload-identities/{binding_id}/status",
        "put",
        "replacePlatformWorkloadIdentityStatus",
        "platform",
        "platform.workload_identities.write",
    ),
];

#[test]
fn workload_status_requires_permissions_and_strict_input() {
    let spec = specification();
    let read = &spec["paths"][OPERATIONS[0].0]["get"];
    let write = &spec["paths"][OPERATIONS[1].0]["put"];
    assert_eq!(
        write["x-additional-required-permissions"],
        json!(["platform.workload_identities.read"])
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
            "#/components/schemas/PlatformWorkloadIdentity"
        );
    }
    let schema = &write["requestBody"]["content"]["application/json"]["schema"];
    for valid in [
        json!({"status":"disabled"}),
        json!({"status":"revoked","reason":"rotation"}),
    ] {
        assert!(matches_schema(&spec, schema, &valid));
    }
    for invalid in [
        json!({}),
        json!(["disabled"]),
        json!({"status":{"disabled":null}}),
        json!({"status":"active"}),
        json!({"status":"disabled","reason":null}),
        json!({"status":"revoked","extra":1}),
    ] {
        assert!(!matches_schema(&spec, schema, &invalid));
    }
}

#[test]
fn workload_status_is_platform_activity() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    for action in [
        "workload_identity.create",
        "workload_identity.disable",
        "workload_identity.revoke",
    ] {
        let event = json!({"id":"event-1","action":action,"module":"workload_identities","result":"success","occurred_at":"2026-12-27T12:00:00Z"});
        assert!(matches_schema(
            &spec,
            &schemas["DashboardInsightEvent"],
            &event
        ));
        assert!(!matches_schema(
            &spec,
            &schemas["OrganizationDashboardInsightEvent"],
            &event
        ));
        let activity = json!({"id":"event-1","action":action,"result":"success","target_type":"workload_identity","target_id":"binding-1","occurred_at":"2026-12-27T12:00:00Z","operation_id":"operation-12345678"});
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
    }
}
