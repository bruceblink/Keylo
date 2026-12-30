use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/certificates/{certificate_id}/renewal-recovery",
        "get",
        "getPlatformCertificateRenewalRecovery",
        "platform",
        "platform.private_ca.certificates.read",
    ),
    (
        "/platform/certificates/{certificate_id}/renewal-recovery",
        "post",
        "queuePlatformCertificateRenewalRecovery",
        "platform",
        "platform.private_ca.certificates.write",
    ),
];

#[test]
fn renewal_recovery_contract_is_strict() {
    let spec = specification();
    let read = &spec["paths"][OPERATIONS[0].0]["get"];
    let write = &spec["paths"][OPERATIONS[1].0]["post"];
    assert_eq!(
        write["x-additional-required-permissions"],
        json!(["platform.private_ca.certificates.read"])
    );
    assert_eq!(
        read["x-additional-required-permissions"],
        json!(["platform.private_ca.certificates.write"])
    );
    let response = resolve(&spec, &read["responses"]["200"]);
    assert_eq!(response["headers"]["ETag"]["required"], true);
    assert_eq!(
        response["headers"]["ETag"]["schema"]["pattern"],
        r#"^"[0-9a-f]{64}"$"#
    );
    let schema = &response["content"]["application/json"]["schema"];
    assert!(matches_schema(
        &spec,
        schema,
        &json!({"certificate_id":"cert-1"})
    ));
    assert!(!matches_schema(
        &spec,
        schema,
        &json!({"certificate_id":"cert-1","task_id":"secret"})
    ));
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
    let key = parameters
        .iter()
        .find(|p| p["name"] == "Idempotency-Key")
        .unwrap();
    assert_eq!(key["schema"]["format"], "uuid");
    assert!(key["schema"]["pattern"]
        .as_str()
        .unwrap()
        .contains("[0-9a-f]"));
    let schema = &write["requestBody"]["content"]["application/json"]["schema"];
    assert!(matches_schema(&spec, schema, &json!({})));
    for invalid in [json!([]), json!(null), json!({"task_id":"x"})] {
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    for status in [
        "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(write["responses"].get(status).is_some());
    }
    let queued = resolve(&spec, &write["responses"]["202"]);
    let schema = &queued["content"]["application/json"]["schema"];
    assert!(matches_schema(
        &spec,
        schema,
        &json!({"certificate_id":"cert-1","status":"queued"})
    ));
    assert!(!matches_schema(
        &spec,
        schema,
        &json!({"certificate_id":"cert-1","status":"queued","task_id":"secret"})
    ));
}

#[test]
fn renewal_recovery_is_platform_activity() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let event = json!({"id":"event-1","action":"certificate.renewal_recover","module":"certificates","result":"success","occurred_at":"2026-12-27T12:00:00Z"});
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
    let activity = json!({"id":"event-1","action":"certificate.renewal_recover","result":"success","target_type":"certificate","target_id":"cert-1","occurred_at":"2026-12-27T12:00:00Z","operation_id":"operation-12345678"});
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
