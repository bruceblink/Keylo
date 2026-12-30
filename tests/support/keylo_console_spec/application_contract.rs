//! Check the organization application catalog and lifecycle contract.

use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/organizations/{organization_id}/applications",
        "get",
        "listOrganizationApplications",
        "organization",
        "organization.applications.read",
    ),
    (
        "/organizations/{organization_id}/applications",
        "post",
        "createOrganizationApplication",
        "organization",
        "organization.applications.write",
    ),
    (
        "/organizations/{organization_id}/applications/{application_id}",
        "get",
        "getOrganizationApplication",
        "organization",
        "organization.applications.read",
    ),
    (
        "/organizations/{organization_id}/applications/{application_id}",
        "put",
        "replaceOrganizationApplication",
        "organization",
        "organization.applications.write",
    ),
    (
        "/organizations/{organization_id}/applications/{application_id}/status",
        "put",
        "replaceOrganizationApplicationStatus",
        "organization",
        "organization.applications.write",
    ),
];

#[test]
fn application_catalog_contract_is_bounded_and_omits_private_fields() {
    let spec = specification();
    let operation = &spec["paths"][OPERATIONS[0].0]["get"];
    let fields: Vec<_> = operation["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p)["name"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["page", "page_size", "q", "status"]);
    assert_eq!(operation["security"], json!([{"sessionCookie": []}]));
    let schemas = &spec["components"]["schemas"];
    let item = &schemas["OrganizationApplication"];
    let valid =
        json!({"id":"app-1","name":"Portal","slug":"portal","kind":"web","status":"active"});
    assert!(matches_schema(&spec, item, &valid));
    for invalid in [
        json!({"id":"app-1","name":"Portal","slug":"portal","kind":"web","status":"active","contact_email":"private"}),
        json!({"id":"app-1","name":"Portal","slug":"portal","kind":"unknown","status":"active"}),
        json!({"id":"app-1","name":"Portal","slug":"portal","kind":"web","status":"deleted"}),
    ] {
        assert!(!matches_schema(&spec, item, &invalid));
    }
    for name in ["OrganizationPermission", "DelegableOrganizationPermission"] {
        let permissions = schemas[name]["enum"].as_array().unwrap();
        assert!(permissions.contains(&json!("organization.applications.read")));
        assert!(permissions
            .windows(2)
            .all(|pair| pair[0].as_str() < pair[1].as_str()));
    }
    let permissions = schemas["Role"]["properties"]["permissions"]["items"]["enum"]
        .as_array()
        .unwrap();
    assert!(permissions
        .windows(2)
        .all(|pair| pair[0].as_str() < pair[1].as_str()));
}

#[test]
fn application_lifecycle_requires_permissions_versions_and_receipts() {
    let spec = specification();
    for &(path, method, _, _, _) in &OPERATIONS[1..] {
        let op = &spec["paths"][path][method];
        let additional = if method == "get" {
            "organization.applications.write"
        } else {
            "organization.applications.read"
        };
        assert_eq!(op["x-additional-required-permissions"], json!([additional]));
        if method == "get" {
            continue;
        }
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
            assert!(op["responses"].get("412").is_some());
        }
        for code in [
            "400", "401", "403", "404", "409", "410", "428", "429", "503",
        ] {
            assert!(op["responses"].get(code).is_some(), "missing {code}");
        }
        let success = if method == "post" { "201" } else { "200" };
        let response = resolve(&spec, &op["responses"][success]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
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
}

#[test]
fn application_lifecycle_schemas_reject_unsafe_or_incomplete_inputs() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let create = &schemas["OrganizationApplicationCreate"];
    let update = &schemas["OrganizationApplicationUpdate"];
    let status = &schemas["OrganizationApplicationStatusRequest"];
    let valid = json!({"name":"Portal","kind":"web","description":null,
        "contact_email":null,"api_base_url":"https://example.test/api"});
    assert!(matches_schema(&spec, update, &valid));
    assert!(matches_schema(
        &spec,
        create,
        &json!({"slug":"portal","name":"Portal","kind":"web"})
    ));
    for invalid in [
        json!({"slug":"Bad","name":"Portal","kind":"web"}),
        json!({"slug":"-bad","name":"Portal","kind":"web"}),
        json!({"slug":"portal","name":"界".repeat(41),"kind":"web"}),
        json!({"slug":"portal","name":"Portal","kind":"unknown"}),
        json!({"slug":"portal","name":"Portal","kind":"web","api_base_url":"http://example.test"}),
        json!({"slug":"portal","name":"Portal","kind":"web","api_base_url":"https://user@example.test"}),
        json!({"slug":"portal","name":"Portal","kind":"web","api_base_url":"https://example.test/?q=1"}),
        json!({"slug":"portal","name":"Portal","kind":"web","api_base_url":"https://example.test/#fragment"}),
    ] {
        assert!(!matches_schema(&spec, create, &invalid));
    }
    assert!(!matches_schema(
        &spec,
        update,
        &json!({"name":"Portal","kind":"web"})
    ));
    let mut with_slug = valid;
    with_slug["slug"] = json!("other");
    assert!(!matches_schema(&spec, update, &with_slug));
    assert!(matches_schema(&spec, status, &json!({"status":"disabled"})));
    assert!(!matches_schema(
        &spec,
        status,
        &json!({"status":"archived"})
    ));
}
