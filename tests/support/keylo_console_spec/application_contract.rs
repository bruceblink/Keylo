//! Check the read-only organization application catalog.

use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[(
    "/organizations/{organization_id}/applications",
    "get",
    "listOrganizationApplications",
    "organization",
    "organization.applications.read",
)];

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
