use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/organizations/{organization_id}/roles/{role_id}/edit-context",
        "get",
        "getOrganizationRoleEditContext",
        "organization",
        "organization.roles.write",
    ),
    (
        "/organizations/{organization_id}/roles/{role_id}",
        "put",
        "replaceOrganizationRole",
        "organization",
        "organization.roles.write",
    ),
    (
        "/organizations/{organization_id}/roles/{role_id}/status",
        "put",
        "replaceOrganizationRoleStatus",
        "organization",
        "organization.roles.write",
    ),
];

#[test]
fn role_definition_audit_is_separate_from_member_role_ids() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let definition = &schemas["AuditRoleDefinitionChange"];
    assert!(matches_schema(
        &spec,
        definition,
        &json!({"before":["old.permission"],"after":[]})
    ));
    for invalid in [
        json!({"before":[]}),
        json!({"before":[],"after":[],"extra":true}),
        json!({"before":["duplicate","duplicate"],"after":[]}),
    ] {
        assert!(!matches_schema(&spec, definition, &invalid));
    }
    assert_eq!(
        schemas["AuditEvent"]["properties"]["role_change"]["$ref"],
        "#/components/schemas/AuditRoleChange"
    );
    assert_eq!(
        schemas["AuditEvent"]["properties"]["role_definition_change"]["$ref"],
        "#/components/schemas/AuditRoleDefinitionChange"
    );
}

#[test]
fn role_edit_requires_all_read_and_assignment_permissions() {
    let spec = specification();
    for (path, method, _, _, _) in OPERATIONS {
        let operation = &spec["paths"][path][method];
        assert_eq!(
            operation["x-additional-required-permissions"],
            json!([
                "organization.roles.read",
                "organization.members.read",
                "organization.members.roles.read",
                "organization.members.roles.write"
            ])
        );
        for code in ["200", "400", "401", "403", "404", "429", "503"] {
            assert!(operation["responses"].get(code).is_some(), "{code}");
        }
    }
    let read = &spec["paths"][OPERATIONS[0].0]["get"];
    assert!(read.get("parameters").is_none());
    let write = &spec["paths"][OPERATIONS[1].0]["put"];
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        let parameter = write["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| resolve(&spec, p))
            .find(|p| p["name"] == name)
            .unwrap();
        assert_eq!(parameter["in"], "header");
        assert_eq!(parameter["required"], name != "X-Step-Up-Proof");
    }
    for code in ["409", "410", "412", "428"] {
        assert!(write["responses"].get(code).is_some(), "{code}");
    }
    let edit = &spec["paths"][OPERATIONS[1].0]["put"];
    let conflict = resolve(&spec, &edit["responses"]["409"]);
    assert_eq!(
        conflict["content"]["application/json"]["examples"]["disabled"]["value"]["code"],
        "invalid_transition"
    );
    let status = &spec["paths"][OPERATIONS[2].0]["put"];
    let conflict = resolve(&spec, &status["responses"]["409"]);
    assert_eq!(
        conflict["content"]["application/json"]["example"]["code"],
        "idempotency_conflict"
    );
    assert_eq!(
        write["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/RoleCreateRequest"
    );
    for response in [
        resolve(&spec, &read["responses"]["200"]),
        resolve(&spec, &write["responses"]["200"]),
    ] {
        assert!(response["headers"].get("ETag").is_some());
    }
}

#[test]
fn role_edit_context_and_permissions_are_strict() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let context = &schemas["OrganizationRoleEditContext"];
    let role = json!({"id":"r1","name":"Support","status":"active","owner_organization_id":"o1",
        "permissions":["organization.members.read"],"grantable":true,"removable":true});
    let valid = json!({"role":role,"delegable_permissions":["organization.members.read"],"direct_member_count":0});
    assert!(matches_schema(&spec, context, &valid));
    for invalid in [
        json!({"role":role,"delegable_permissions":[],"direct_member_count":-1}),
        json!({"role":role,"delegable_permissions":["organization.roles.write"],"direct_member_count":0}),
        json!({"role":role,"direct_member_count":0}),
        json!({"role":role,"delegable_permissions":[],"direct_member_count":0,"extra":true}),
    ] {
        assert!(!matches_schema(&spec, context, &invalid), "{invalid}");
    }
    let permissions = schemas["OrganizationPermission"]["enum"]
        .as_array()
        .unwrap();
    assert!(permissions.contains(&json!("organization.roles.write")));
    let delegable = schemas["DelegableOrganizationPermission"]["enum"]
        .as_array()
        .unwrap();
    assert!(!delegable.contains(&json!("organization.roles.write")));
    assert!(!matches_schema(
        &spec,
        &schemas["RoleCreateRequest"],
        &json!({"name":"Support","permissions":["organization.roles.write"]})
    ));
}

#[test]
fn role_status_requires_strict_state_version_and_audit_contract() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let write = &spec["paths"][OPERATIONS[2].0]["put"];
    let request = &schemas["ReplaceOrganizationRoleStatusRequest"];
    for status in ["active", "disabled"] {
        assert!(matches_schema(&spec, request, &json!({"status":status})));
    }
    for invalid in [
        json!({}),
        json!({"status":"pending"}),
        json!({"status":"active","name":"other"}),
    ] {
        assert!(!matches_schema(&spec, request, &invalid), "{invalid}");
    }
    assert_eq!(
        write["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ReplaceOrganizationRoleStatusRequest"
    );
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        let parameter = write["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| resolve(&spec, p))
            .find(|p| p["name"] == name)
            .unwrap();
        assert_eq!(parameter["required"], name != "X-Step-Up-Proof");
    }
    for code in ["409", "410", "412", "428"] {
        assert!(write["responses"].get(code).is_some(), "{code}");
    }
    let response = resolve(&spec, &write["responses"]["200"]);
    assert!(response["headers"].get("ETag").is_some());
    for schema in ["DashboardInsightEvent", "WorkbenchActivity"] {
        let actions = schemas[schema]["properties"]["action"]["enum"]
            .as_array()
            .unwrap();
        assert!(
            actions.contains(&json!("role.disable")) && actions.contains(&json!("role.enable"))
        );
    }
}
