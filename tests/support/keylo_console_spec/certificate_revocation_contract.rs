use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/certificates/{certificate_id}",
        "get",
        "getPlatformCertificate",
        "platform",
        "platform.private_ca.certificates.read",
    ),
    (
        "/platform/certificates/{certificate_id}/revocation",
        "put",
        "revokePlatformCertificate",
        "platform",
        "platform.private_ca.certificates.write",
    ),
];

#[test]
fn certificate_revocation_contract_is_strict() {
    let spec = specification();
    let read = &spec["paths"][OPERATIONS[0].0]["get"];
    let write = &spec["paths"][OPERATIONS[1].0]["put"];
    assert_eq!(
        write["x-additional-required-permissions"],
        json!(["platform.private_ca.certificates.read"])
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
            "#/components/schemas/PlatformCertificate"
        );
    }
    let parameters: Vec<_> = write["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p))
        .collect();
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        assert_eq!(
            parameters.iter().find(|p| p["name"] == name).unwrap()["required"],
            name != "X-Step-Up-Proof"
        );
    }
    for status in [
        "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(write["responses"].get(status).is_some());
    }
    let schema = &write["requestBody"]["content"]["application/json"]["schema"];
    assert!(matches_schema(
        &spec,
        schema,
        &json!({"reason":"retired key"})
    ));
    for invalid in [
        json!({}),
        json!({"reason":7}),
        json!({"reason":"x","status":"revoked"}),
    ] {
        assert!(!matches_schema(&spec, schema, &invalid));
    }
}

#[test]
fn certificate_revocation_is_platform_activity() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let event = json!({"id":"event-1","action":"certificate.revoke","module":"certificates","result":"success","occurred_at":"2026-12-27T12:00:00Z"});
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
    let activity = json!({"id":"event-1","action":"certificate.revoke","result":"success","target_type":"certificate","target_id":"cert-1","occurred_at":"2026-12-27T12:00:00Z","operation_id":"operation-12345678"});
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
