use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/workload-identities",
        "post",
        "createPlatformWorkloadIdentity",
        "platform",
        "platform.workload_identities.write",
    ),
    (
        "/platform/workload-identity-candidates",
        "get",
        "listPlatformWorkloadIdentityCandidates",
        "platform",
        "platform.workload_identities.write",
    ),
];

#[test]
fn creation_and_candidates_require_all_permissions() {
    let spec = specification();
    for &(path, method, ..) in OPERATIONS {
        let operation = &spec["paths"][path][method];
        assert_eq!(
            operation["x-additional-required-permissions"],
            json!([
                "platform.workload_identities.read",
                "platform.private_ca.trust_domains.read"
            ])
        );
    }
    let create = &spec["paths"][OPERATIONS[0].0]["post"];
    let parameters: Vec<_> = create["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| resolve(&spec, value))
        .collect();
    for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
        assert_eq!(
            parameters.iter().find(|p| p["name"] == name).unwrap()["required"],
            name != "X-Step-Up-Proof"
        );
    }
    assert!(!parameters.iter().any(|p| p["name"] == "If-Match"));
    let response = resolve(&spec, &create["responses"]["201"]);
    assert_eq!(response["headers"]["ETag"]["required"], true);
    assert_eq!(
        response["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/PlatformWorkloadIdentity"
    );
}

#[test]
fn creation_accepts_only_explicit_principal_choices() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["PlatformWorkloadIdentityCreate"];
    let base = json!({"certificate_pem":"public certificate","principal":{"type":"existing","principal_id":"p"}});
    assert!(matches_schema(&spec, schema, &base));
    let mut new = base.clone();
    new["principal"] = json!({"type":"new_device","display_name":"device"});
    assert!(matches_schema(&spec, schema, &new));
    for principal in [
        json!({"type":"existing","principal_id":"p","display_name":"changed"}),
        json!({"type":"new_device","display_name":"device","principal_id":"p"}),
        json!({"type":"new_service","display_name":"service"}),
    ] {
        let mut invalid = base.clone();
        invalid["principal"] = principal;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    let mut invalid = base;
    invalid["organization_id"] = json!("org");
    assert!(!matches_schema(&spec, schema, &invalid));
}

#[test]
fn creation_is_platform_audit_activity() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let action = "workload_identity.create";
    let event = json!({"id":"event-1","action":action,"module":"workload_identities",
        "result":"success","occurred_at":"2026-12-27T12:00:00Z"});
    assert!(matches_schema(
        &spec,
        &schemas["DashboardInsightEvent"],
        &event
    ));
    let activity = json!({"id":"event-1","action":action,"result":"success",
        "target_type":"workload_identity","target_id":"binding-1",
        "occurred_at":"2026-12-27T12:00:00Z","operation_id":"operation-12345678"});
    assert!(matches_schema(
        &spec,
        &schemas["WorkbenchActivity"],
        &activity
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["OrganizationDashboardInsightEvent"],
        &event
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["OrganizationWorkbenchActivity"],
        &activity
    ));
}
