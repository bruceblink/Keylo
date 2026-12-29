//! Verify approval request, authorization and recovery contracts.

use super::{matches_schema, resolve, specification};
use serde_json::json;

fn headers(spec: &serde_json::Value, operation: &serde_json::Value) -> Vec<String> {
    operation["parameters"]
        .as_array()
        .expect("write parameters")
        .iter()
        .map(|parameter| {
            resolve(spec, parameter)["name"]
                .as_str()
                .expect("parameter name")
                .to_owned()
        })
        .collect()
}

#[test]
fn approval_writes_bind_versions_and_step_up() {
    let spec = specification();
    let paths = &spec["paths"];
    let workflow = "/organizations/{organization_id}/approval-workflows/announcement-publication";
    let requests = "/organizations/{organization_id}/approvals";
    let mut operations = vec![
        &paths[format!("{workflow}/draft")]["put"],
        &paths[format!("{workflow}/publication")]["post"],
        &paths[format!("{workflow}/deactivation")]["post"],
        &paths[requests]["post"],
    ];
    let archival = "/organizations/{organization_id}/approval-workflows/announcement-archival";
    for (suffix, method) in [
        ("", "get"),
        ("/draft", "put"),
        ("/publication", "post"),
        ("/deactivation", "post"),
    ] {
        let operation = &paths[format!("{archival}{suffix}")][method];
        assert_eq!(
            operation["x-required-permission"],
            "organization.approvals.manage"
        );
        if method != "get" {
            operations.push(operation);
        }
    }
    for action in ["decision", "withdrawal", "execution"] {
        operations.push(&paths[format!("{requests}/{{approval_id}}/{action}")]["post"]);
    }
    for operation in operations {
        let names = headers(&spec, operation);
        for required in ["Origin", "If-Match", "Idempotency-Key"] {
            assert!(names.iter().any(|name| name == required));
        }
        let withdrawal = operation["operationId"] == "withdrawOrganizationApproval";
        assert_eq!(
            names.iter().any(|name| name == "X-Step-Up-Proof"),
            !withdrawal
        );
        for status in ["409", "410", "412", "428"] {
            assert!(operation["responses"].get(status).is_some());
        }
        let success = if operation["operationId"] == "submitOrganizationApproval" {
            "201"
        } else {
            "200"
        };
        assert_eq!(
            operation["responses"][success]["headers"]["ETag"]["required"],
            true
        );
    }
    let list = &paths[requests]["get"];
    assert_eq!(
        list["x-required-permissions-by-view"]["assigned"],
        json!([
            "organization.announcements.read",
            "organization.approvals.review"
        ])
    );
    assert_eq!(
        list["x-required-permissions-by-view"]["requested"],
        json!(["organization.announcements.read"])
    );
}

#[test]
fn approval_inputs_and_views_limit_sensitive_fields() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let decision = &schemas["OrganizationApprovalDecision"];
    assert!(matches_schema(
        &spec,
        decision,
        &json!({"decision":"approve"})
    ));
    assert!(!matches_schema(
        &spec,
        decision,
        &json!({"decision":"other"})
    ));
    assert!(!matches_schema(
        &spec,
        decision,
        &json!({"decision":"reject","comment":"字".repeat(501)})
    ));
    assert!(!matches_schema(
        &spec,
        decision,
        &json!({"decision":"reject","comment":"a\nb"})
    ));
    assert_eq!(
        decision["allOf"][0]["if"]["properties"]["decision"]["const"],
        "reject"
    );
    assert_eq!(decision["allOf"][0]["then"]["required"], json!(["comment"]));
    let summary = &schemas["OrganizationApproval"];
    let detail = &schemas["OrganizationApprovalDetail"];
    for schema in [&schemas["OrganizationApprovalCreate"], summary, detail] {
        assert_eq!(
            schema["properties"]["kind"]["enum"],
            json!(["announcement_publish", "announcement_archive"])
        );
    }
    assert!(summary["properties"].get("decision_comment").is_none());
    assert!(summary["properties"].get("announcement").is_none());
    assert!(detail["properties"].get("decision_comment").is_some());
    assert_eq!(
        detail["properties"]["announcement"]["$ref"],
        "#/components/schemas/Announcement"
    );
    assert!(summary["properties"]["failure_code"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("approval_expired")));
}
