//! Check the department contract, including strict inputs and write safeguards.

use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/organizations/{organization_id}/departments",
        "get",
        "listOrganizationDepartments",
        "organization",
        "organization.departments.read",
    ),
    (
        "/organizations/{organization_id}/departments",
        "post",
        "createOrganizationDepartment",
        "organization",
        "organization.departments.write",
    ),
    (
        "/organizations/{organization_id}/departments/{department_id}",
        "get",
        "getOrganizationDepartment",
        "organization",
        "organization.departments.read",
    ),
    (
        "/organizations/{organization_id}/departments/{department_id}",
        "put",
        "replaceOrganizationDepartment",
        "organization",
        "organization.departments.write",
    ),
    (
        "/organizations/{organization_id}/departments/{department_id}/status",
        "put",
        "replaceOrganizationDepartmentStatus",
        "organization",
        "organization.departments.write",
    ),
];

#[test]
fn department_operations_require_scope_versions_and_receipts() {
    let spec = specification();
    let list = &spec["paths"][OPERATIONS[0].0]["get"];
    let fields: Vec<_> = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p)["name"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["page", "page_size", "q", "status", "parent_id"]);
    for &(path, method, _, _, _) in OPERATIONS {
        let op = &spec["paths"][path][method];
        if method == "get" {
            continue;
        }
        assert_eq!(
            op["x-additional-required-permissions"],
            json!(["organization.departments.read"])
        );
        for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
            let param = op["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| resolve(&spec, p))
                .find(|p| p["name"] == name)
                .unwrap();
            assert_eq!(param["required"], name != "X-Step-Up-Proof");
        }
        if method == "put" {
            assert!(op["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| resolve(&spec, p))
                .any(|p| p["name"] == "If-Match" && p["required"] == true));
            for status in ["412", "428"] {
                assert!(op["responses"].get(status).is_some());
            }
        }
        let conflict = resolve(&spec, &op["responses"]["409"]);
        for (name, code) in [
            ("duplicate", "conflict"),
            ("transition", "invalid_transition"),
            ("operation", "idempotency_conflict"),
        ] {
            assert_eq!(
                conflict["content"]["application/json"]["examples"][name]["value"]["code"],
                code
            );
        }
    }
    for (path, method, code) in [
        (OPERATIONS[1].0, "post", "201"),
        (OPERATIONS[2].0, "get", "200"),
        (OPERATIONS[3].0, "put", "200"),
        (OPERATIONS[4].0, "put", "200"),
    ] {
        let response = resolve(&spec, &spec["paths"][path][method]["responses"][code]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
    }
}

#[test]
fn department_schemas_require_explicit_parent_and_reject_invalid_values() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let input = &schemas["OrganizationDepartmentRequest"];
    let valid = json!({"code":"OPS","name":"运营部","parent_id":null,"sort_order":0});
    assert!(matches_schema(&spec, input, &valid));
    for invalid in [
        json!({"code":"OPS","name":"运营部","sort_order":0}),
        json!({"code":"  ","name":"运营部","parent_id":null,"sort_order":0}),
        json!({"code":"OPS","name":"bad\nname","parent_id":null,"sort_order":0}),
        json!({"code":"x".repeat(65),"name":"Name","parent_id":null,"sort_order":0}),
        json!({"code":"OPS","name":"Name","parent_id":null,"sort_order":-1}),
        json!({"code":"OPS","name":"Name","parent_id":null,"sort_order":2147483648u64}),
        json!({"code":"OPS","name":"Name","parent_id":null,"sort_order":0,"status":"active"}),
    ] {
        assert!(!matches_schema(&spec, input, &invalid), "{invalid}");
    }
    let status = &schemas["OrganizationDepartmentStatusRequest"];
    assert!(matches_schema(&spec, status, &json!({"status":"disabled"})));
    assert!(!matches_schema(&spec, status, &json!({"status":"unknown"})));
    assert!(!matches_schema(
        &spec,
        status,
        &json!({"status":"active","extra":true})
    ));
    for name in ["OrganizationPermission", "DelegableOrganizationPermission"] {
        let values = schemas[name]["enum"].as_array().unwrap();
        for permission in [
            "organization.departments.read",
            "organization.departments.write",
        ] {
            assert!(values.contains(&json!(permission)));
        }
    }
}
