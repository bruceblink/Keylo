use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/organizations/{organization_id}/role-permissions",
        "get",
        "listOrganizationRolePermissions",
        "organization",
        "organization.roles.create",
    ),
    (
        "/organizations/{organization_id}/roles",
        "post",
        "createOrganizationRole",
        "organization",
        "organization.roles.create",
    ),
];

#[test]
fn role_creation_requires_current_permissions_and_browser_protection() {
    let spec = specification();
    for (path, method, _, _, _) in OPERATIONS {
        let operation = &spec["paths"][path][method];
        assert_eq!(
            operation["x-additional-required-permissions"],
            json!(["organization.roles.read"])
        );
        for code in ["400", "401", "403", "404", "429", "503"] {
            assert!(operation["responses"].get(code).is_some(), "{code}");
        }
    }
    let read = &spec["paths"][OPERATIONS[0].0]["get"];
    assert!(read.get("parameters").is_none());
    let create = &spec["paths"][OPERATIONS[1].0]["post"];
    let parameters = create["parameters"].as_array().unwrap();
    for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
        let parameter = parameters
            .iter()
            .map(|p| resolve(&spec, p))
            .find(|p| p["name"] == name)
            .expect("browser write header");
        assert_eq!(parameter["in"], "header");
        assert_eq!(parameter["required"], name != "X-Step-Up-Proof");
    }
    for code in ["201", "409", "410", "428"] {
        assert!(create["responses"].get(code).is_some(), "{code}");
    }
    assert_eq!(
        resolve(&spec, &create["responses"]["409"])["content"]["application/json"]["examples"]
            ["nameConflict"]["value"]["code"],
        "role_name_conflict"
    );
    assert_eq!(
        create["responses"]["201"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Role"
    );
}

#[test]
fn role_creation_and_catalog_schemas_exclude_reserved_permissions() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let request = &schemas["RoleCreateRequest"];
    assert_eq!(request["additionalProperties"], false);
    assert_eq!(
        request["properties"]["name"]["x-trim-before-validation"],
        true
    );
    assert_eq!(request["properties"]["name"]["x-trimmed-max-length"], 80);
    assert!(matches_schema(
        &spec,
        request,
        &json!({"name":"Support","permissions":["organization.members.read"]})
    ));
    for name in [
        "".to_owned(),
        " ".to_owned(),
        "Bad\nName".to_owned(),
        " Organization_Admin ".to_owned(),
        "普通成员".to_owned(),
        "x".repeat(81),
    ] {
        assert!(!matches_schema(
            &spec,
            request,
            &json!({"name":name,"permissions":["organization.members.read"]})
        ));
    }
    assert!(matches_schema(
        &spec,
        request,
        &json!({"name":"  Support  ","permissions":["organization.members.read"]})
    ));
    for invalid in [
        json!({"name":"Support","permissions":[]}),
        json!({"name":"Support","permissions":["organization.members.read","organization.members.read"]}),
        json!({"name":"Support","permissions":["organization.roles.create"]}),
        json!({"name":"Support","permissions":["organization.members.roles.write"]}),
        json!({"name":"Support","permissions":["platform.accounts.read"]}),
        json!({"name":"Support","permissions":["organization.unknown"]}),
        json!({"name":"Support","permissions":["organization.members.read"],"owner_organization_id":"other"}),
    ] {
        assert!(!matches_schema(&spec, request, &invalid), "{invalid}");
    }
    let catalog = &schemas["OrganizationRolePermissions"];
    assert!(matches_schema(
        &spec,
        catalog,
        &json!({"permissions":["organization.members.read"]})
    ));
    assert!(!matches_schema(
        &spec,
        catalog,
        &json!({"permissions":["organization.roles.create"]})
    ));
    let session = &schemas["SelectedSession"]["properties"]["permissions"]["items"];
    let session_permissions = resolve(&spec, session)["enum"].as_array().unwrap();
    assert!(session_permissions.contains(&json!("organization.roles.create")));
    assert_eq!(
        session_permissions,
        schemas["Role"]["properties"]["permissions"]["items"]["enum"]
            .as_array()
            .unwrap()
    );
}
