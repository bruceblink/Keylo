use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/certificate-profiles/{profile_id}",
        "get",
        "getPlatformCertificateProfile",
        "platform",
        "platform.private_ca.profiles.read",
    ),
    (
        "/platform/certificate-profiles/{profile_id}/status",
        "put",
        "activatePlatformCertificateProfile",
        "platform",
        "platform.private_ca.profiles.write",
    ),
];

#[test]
fn profile_activation_requires_strict_input_and_both_permissions() {
    let spec = specification();
    let read = &spec["paths"][OPERATIONS[0].0]["get"];
    let write = &spec["paths"][OPERATIONS[1].0]["put"];
    assert_eq!(
        write["x-additional-required-permissions"],
        json!(["platform.private_ca.profiles.read"])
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
            "#/components/schemas/PlatformCertificateProfileDetail"
        );
    }
    let schema = &write["requestBody"]["content"]["application/json"]["schema"];
    assert!(matches_schema(&spec, schema, &json!({"status":"active"})));
    for invalid in [
        json!({}),
        json!(["active"]),
        json!({"status":{"active":null}}),
        json!({"status":"draft"}),
        json!({"status":"active","extra":1}),
    ] {
        assert!(!matches_schema(&spec, schema, &invalid));
    }
}

#[test]
fn profile_activation_is_platform_activity() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let event = json!({"id":"event-1","action":"certificate_profile.activate","module":"certificate_profiles","result":"success","occurred_at":"2026-12-27T12:00:00Z"});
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
    let activity = json!({"id":"event-1","action":"certificate_profile.activate","result":"success","target_type":"certificate_profile","target_id":"profile-1","occurred_at":"2026-12-27T12:00:00Z","operation_id":"operation-12345678"});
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
