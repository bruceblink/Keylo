use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn member_detail_uses_the_strict_list_projection_without_query_parameters() {
    let spec = specification();
    let path = &spec["paths"]["/organizations/{organization_id}/members/{member_id}"];
    let operation = &path["get"];
    assert_eq!(
        path["parameters"],
        json!([
            {"$ref":"#/components/parameters/OrganizationId"},
            {"$ref":"#/components/parameters/MemberId"}
        ])
    );
    assert!(operation.get("parameters").is_none());
    let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(schema["$ref"], "#/components/schemas/Member");
    let mut body = json!({"id":"principal-1","user_id":"user-2","name":"member","status":"active"});
    assert!(matches_schema(&spec, schema, &body));
    body["password_hash"] = json!("not-permitted");
    assert!(!matches_schema(&spec, schema, &body));
}

#[test]
fn organization_reads_declare_scoped_permissions_and_pagination() {
    let spec = specification();
    for (path, permission) in [
        (
            "/organizations/{organization_id}/members",
            "organization.members.read",
        ),
        (
            "/organizations/{organization_id}/members/{member_id}",
            "organization.members.read",
        ),
        (
            "/organizations/{organization_id}/roles",
            "organization.roles.read",
        ),
        (
            "/organizations/{organization_id}/members/{member_id}/roles",
            "organization.members.roles.read",
        ),
    ] {
        let operation = &spec["paths"][path]["get"];
        assert_eq!(operation["x-required-permission"], permission);
        assert_eq!(operation["security"], json!([{"sessionCookie": []}]));
        for status in ["200", "400", "401", "403", "404", "429", "503"] {
            assert!(
                operation["responses"].get(status).is_some(),
                "{path}: {status}"
            );
        }
        if !path.contains("{member_id}") {
            let parameters: Vec<_> = operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|parameter| resolve(&spec, parameter))
                .collect();
            for (name, min, max, default) in [("page", 1, 1_000_000, 1), ("page_size", 1, 100, 20)]
            {
                let parameter = parameters.iter().find(|item| item["name"] == name).unwrap();
                assert_eq!(parameter["in"], "query");
                assert_eq!(
                    parameter["schema"],
                    json!({
                        "type":"integer", "minimum":min, "maximum":max, "default":default
                    })
                );
            }
        }
    }
}

#[test]
fn visible_roles_include_permissions_and_hidden_roles_have_no_identifier_field() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let role = json!({
        "id":"role-member", "name":"organization_member", "permissions":["organization.members.read"],
        "status":"active", "grantable":true, "removable":true
    });
    assert!(matches_schema(&spec, &schemas["Role"], &role));
    let mut missing = role.clone();
    missing.as_object_mut().unwrap().remove("permissions");
    assert!(!matches_schema(&spec, &schemas["Role"], &missing));
    let mut duplicate = role.clone();
    duplicate["permissions"] = json!(["organization.members.read", "organization.members.read"]);
    assert!(!matches_schema(&spec, &schemas["Role"], &duplicate));
    let mut unsupported = role;
    unsupported["permissions"] = json!(["organization.unsupported"]);
    assert!(!matches_schema(&spec, &schemas["Role"], &unsupported));
    let assignments = json!({
        "member_id":"principal-1", "role_ids":[], "protected_roles":[], "has_protected_roles":true
    });
    assert!(matches_schema(&spec, &schemas["MemberRoles"], &assignments));
    let mut leaked = assignments;
    leaked["hidden_role_ids"] = json!(["hidden-1"]);
    assert!(!matches_schema(&spec, &schemas["MemberRoles"], &leaked));
}

#[test]
fn member_roles_require_a_strong_etag_in_the_read_response() {
    let spec = specification();
    let operation =
        &spec["paths"]["/organizations/{organization_id}/members/{member_id}/roles"]["get"];
    let response = resolve(&spec, &operation["responses"]["200"]);
    let etag = &response["headers"]["ETag"];
    assert_eq!(etag["required"], true);
    assert_eq!(etag["schema"]["pattern"], "^\"[0-9a-f]{64}\"$");
    let if_match = &spec["components"]["parameters"]["IfMatch"];
    assert_eq!(if_match["schema"]["pattern"], etag["schema"]["pattern"]);
    let strong = format!("\"{}\"", "a".repeat(64));
    assert!(matches_schema(&spec, &etag["schema"], &json!(strong)));
    for invalid in [
        format!("W/{strong}"),
        "*".into(),
        format!("{strong}, {strong}"),
        "\"short\"".into(),
    ] {
        assert!(!matches_schema(&spec, &if_match["schema"], &json!(invalid)));
    }
}

#[test]
fn audit_and_receipt_document_current_access_and_filters() {
    let spec = specification();
    let audit = &spec["paths"]["/organizations/{organization_id}/audit-events"]["get"];
    let platform_audit = &spec["paths"]["/platform/audit-events"]["get"];
    assert_eq!(audit["x-required-permission"], "organization.audit.read");
    assert_eq!(
        platform_audit["x-required-permission"],
        "platform.audit.read"
    );
    assert_eq!(audit["security"], json!([{"sessionCookie": []}]));
    assert_eq!(audit["parameters"], platform_audit["parameters"]);
    let parameters: Vec<_> = audit["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter)["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        parameters,
        [
            "page",
            "page_size",
            "operation_id",
            "request_id",
            "actor_id",
            "target_id",
            "from",
            "to",
            "action",
            "result"
        ]
    );
    let filters = &spec["components"]["parameters"];
    assert_eq!(filters["AuditAction"]["schema"]["maxLength"], 80);
    assert_eq!(
        filters["AuditResult"]["schema"]["enum"],
        json!(["success", "denied", "failed"])
    );
    for status in ["200", "400", "401", "403", "404", "429", "503"] {
        assert!(audit["responses"].get(status).is_some());
    }
    let receipt = &spec["paths"]["/operations/{operation_id}"]["get"];
    assert_eq!(receipt["x-access-scope"], "operation");
    assert_eq!(receipt["security"], json!([{"sessionCookie": []}]));
    for status in ["200", "400", "401", "403", "404", "410", "429", "503"] {
        assert!(receipt["responses"].get(status).is_some());
    }
}
