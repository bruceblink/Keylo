use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/organizations/{organization_id}/roles/{role_id}",
        "get",
        "getOrganizationRole",
        "organization",
        "organization.roles.read",
    ),
    (
        "/organizations/{organization_id}/roles/{role_id}/members",
        "get",
        "listOrganizationRoleMembers",
        "organization",
        "organization.roles.read",
    ),
];

#[test]
fn role_detail_and_members_require_distinct_permissions_and_paths() {
    let spec = specification();
    let paths = &spec["paths"];
    let detail = &paths[OPERATIONS[0].0];
    let members = &paths[OPERATIONS[1].0];
    for path in [detail, members] {
        let params: Vec<_> = path["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| resolve(&spec, p))
            .collect();
        assert_eq!(
            params
                .iter()
                .map(|p| p["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["organization_id", "role_id"]
        );
        for param in params {
            assert_eq!(param["in"], "path");
            assert_eq!(param["required"], true);
            assert_eq!(param["schema"]["minLength"], 1);
            assert_eq!(param["schema"]["x-no-control-characters"], true);
        }
        for status in ["200", "400", "401", "403", "404", "429", "503"] {
            assert!(path["get"]["responses"].get(status).is_some(), "{status}");
        }
    }
    assert!(detail["get"].get("parameters").is_none());
    assert!(detail["get"]
        .get("x-additional-required-permissions")
        .is_none());
    assert_eq!(
        members["get"]["x-additional-required-permissions"],
        json!([
            "organization.members.read",
            "organization.members.roles.read"
        ])
    );
    let pagination: Vec<_> = members["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p)["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(pagination, ["page", "page_size", "q", "status"]);
    for (operation, schema) in [(detail, "Role"), (members, "MemberPage")] {
        let response = resolve(&spec, &operation["get"]["responses"]["200"]);
        assert_eq!(
            response["content"]["application/json"]["schema"]["$ref"],
            format!("#/components/schemas/{schema}")
        );
    }
}

#[test]
fn role_detail_uses_the_same_strict_visible_role_as_the_list() {
    let spec = specification();
    let role = &spec["components"]["schemas"]["Role"];
    let example = json!({
        "id": "role-1", "name": "organization_member", "permissions": [],
        "status": "active", "grantable": false, "removable": false, "restriction_reason": "role_not_managed"
    });
    assert!(matches_schema(&spec, role, &example));
    for (key, value) in [
        ("scope", json!("platform")),
        ("permissions", json!(["platform.accounts.read"])),
        ("restriction_reason", json!("unknown")),
        ("members", json!([])),
    ] {
        let mut invalid = example.clone();
        invalid[key] = value;
        assert!(!matches_schema(&spec, role, &invalid), "{key}");
    }
    let member = &spec["components"]["schemas"]["Member"];
    for status in ["active", "disabled"] {
        let item = json!({
            "id": "principal-1", "user_id": "user-1", "name": "member", "status": status
        });
        assert!(matches_schema(&spec, member, &item));
    }
}

#[test]
fn role_ownership_is_optional_nonempty_and_excludes_builtin_roles() {
    let spec = specification();
    let role = &spec["components"]["schemas"]["Role"];
    let shared = json!({
        "id": "keylo-console-org-member", "name": "organization_member",
        "permissions": [], "status": "active", "grantable": true, "removable": true
    });
    assert!(matches_schema(&spec, role, &shared));
    let custom = json!({
        "id": "custom-role", "name": "Support", "owner_organization_id": "org-1",
        "permissions": ["organization.members.read"], "status": "active", "grantable": true, "removable": true
    });
    assert!(matches_schema(&spec, role, &custom));
    for invalid_owner in [json!(null), json!(""), json!(" "), json!("org\n1")] {
        let mut invalid = custom.clone();
        invalid["owner_organization_id"] = invalid_owner;
        assert!(!matches_schema(&spec, role, &invalid));
    }
    for id in ["keylo-console-org-admin", "keylo-console-org-member"] {
        let mut invalid = shared.clone();
        invalid["owner_organization_id"] = json!("org-1");
        invalid["id"] = json!(id);
        assert!(!matches_schema(&spec, role, &invalid));
    }
}

#[test]
fn role_status_is_required_and_limited_to_active_or_disabled() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["Role"];
    let role = json!({"id":"r1","name":"Support","owner_organization_id":"o1",
        "permissions":["organization.members.read"],"status":"disabled","grantable":false,
        "removable":false,"restriction_reason":"role_disabled"});
    assert!(matches_schema(&spec, schema, &role));
    for status in [json!(null), json!("pending")] {
        let mut invalid = role.clone();
        invalid["status"] = status;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    let mut missing = role;
    missing.as_object_mut().unwrap().remove("status");
    assert!(!matches_schema(&spec, schema, &missing));
}
