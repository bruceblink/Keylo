use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/identity-sources",
        "post",
        "createPlatformIdentitySource",
        "platform",
        "platform.identity_sources.write",
    ),
    (
        "/platform/identity-sources/{source_id}",
        "put",
        "replacePlatformIdentitySource",
        "platform",
        "platform.identity_sources.write",
    ),
    (
        "/platform/identity-sources/{source_id}",
        "get",
        "getPlatformIdentitySource",
        "platform",
        "platform.identity_sources.read",
    ),
    (
        "/platform/identity-sources/{source_id}/status",
        "put",
        "replacePlatformIdentitySourceStatus",
        "platform",
        "platform.identity_sources.write",
    ),
];

#[test]
fn status_requires_both_permissions_and_strict_boolean() {
    let spec = specification();
    let read = &spec["paths"][OPERATIONS[2].0]["get"];
    let write = &spec["paths"][OPERATIONS[3].0]["put"];
    assert_eq!(
        write["x-additional-required-permissions"],
        json!(["platform.identity_sources.read"])
    );
    for (operation, schema) in [
        (
            read,
            "#/components/schemas/PlatformIdentitySourcePublicDetail",
        ),
        (write, "#/components/schemas/PlatformIdentitySource"),
    ] {
        let response = resolve(&spec, &operation["responses"]["200"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            response["headers"]["ETag"]["schema"]["pattern"],
            r#"^"[0-9a-f]{64}"$"#
        );
        assert_eq!(
            response["content"]["application/json"]["schema"]["$ref"],
            schema
        );
    }
    let headers: Vec<_> = write["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p))
        .collect();
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        let param = headers.iter().find(|p| p["name"] == name).unwrap();
        assert_eq!(param["required"], name != "X-Step-Up-Proof");
    }
    for status in [
        "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(write["responses"].get(status).is_some(), "{status}");
    }
    let schema = &write["requestBody"]["content"]["application/json"]["schema"];
    for valid in [json!({"active":true}), json!({"active":false})] {
        assert!(matches_schema(&spec, schema, &valid));
    }
    for invalid in [
        json!({}),
        json!({"active":"false"}),
        json!({"active":false,"config":{}}),
    ] {
        assert!(!matches_schema(&spec, schema, &invalid));
    }
}

#[test]
fn identity_source_events_are_platform_only() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    for action in ["identity_source.enable", "identity_source.disable"] {
        let event = json!({"id":"event-1", "action":action, "module":"identity_sources", "result":"success", "occurred_at":"2026-12-27T12:00:00Z"});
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
        let activity = json!({"id":"event-1", "action":action, "result":"success", "target_type":"identity_source", "target_id":"source-1", "occurred_at":"2026-12-27T12:00:00Z", "operation_id":"operation-12345678"});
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
}

#[test]
fn platform_identity_source_list_is_strict_and_exposes_its_permission() {
    let spec = specification();
    let list = &spec["paths"]["/platform/identity-sources"]["get"];
    let parameters: Vec<_> = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter))
        .collect();
    assert_eq!(
        parameters
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["page", "page_size", "q", "status"]
    );
    assert_eq!(parameters[2]["schema"]["maxLength"], 128);
    assert_eq!(parameters[2]["schema"]["x-no-control-characters"], true);
    assert_eq!(
        parameters[3]["schema"]["enum"],
        json!(["active", "disabled"])
    );
    for status in ["200", "400", "401", "403", "404", "429", "503"] {
        assert!(list["responses"].get(status).is_some(), "{status}");
    }
    let payload = &list["responses"]["200"]["content"]["application/json"];
    let mut example = payload["example"].clone();
    assert!(matches_schema(&spec, &payload["schema"], &example));
    for field in ["config", "claim_mapping", "issuer", "organization_id"] {
        example["items"][0][field] = json!("internal");
        assert!(!matches_schema(&spec, &payload["schema"], &example));
        example["items"][0].as_object_mut().unwrap().remove(field);
    }
    for source_type in ["local_password", "oauth2", "oidc_upstream", "ldap"] {
        example["items"][0]["source_type"] = json!(source_type);
        assert!(matches_schema(&spec, &payload["schema"], &example));
    }
    example["items"][0]["source_type"] = json!("auth0");
    assert!(!matches_schema(&spec, &payload["schema"], &example));
    for session in ["Session", "SelectedSession"] {
        let permission =
            &spec["components"]["schemas"][session]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permission,
            &json!("platform.identity_sources.read")
        ));
    }
}

#[test]
fn creation_and_edit_require_proof_and_never_return_credentials() {
    let spec = specification();
    let create = &spec["paths"][OPERATIONS[0].0]["post"];
    let edit = &spec["paths"][OPERATIONS[1].0]["put"];
    for (operation, version, status) in [(create, false, "201"), (edit, true, "200")] {
        assert_eq!(
            operation["x-additional-required-permissions"],
            json!(["platform.identity_sources.read"])
        );
        let headers: Vec<_> = operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| resolve(&spec, p))
            .collect();
        for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
            assert!(headers.iter().any(|p| p["name"] == name));
        }
        assert_eq!(headers.iter().any(|p| p["name"] == "If-Match"), version);
        let response = resolve(&spec, &operation["responses"][status]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        let payload = &response["content"]["application/json"];
        assert!(matches_schema(
            &spec,
            &payload["schema"],
            &payload["example"]
        ));
        let mut leaked = payload["example"].clone();
        leaked["connection"]["client_secret"] = json!("synthetic");
        assert!(!matches_schema(&spec, &payload["schema"], &leaked));
    }
    let create_schema = &create["requestBody"]["content"]["application/json"]["schema"];
    let valid = json!({"name":"staff","display_name":"Staff","issuer":"https://idp.example.test",
        "client_id":"client","client_secret":"synthetic","redirect_uri":"https://keylo.example.test/v1/upstream/oidc/callback"});
    assert!(matches_schema(&spec, create_schema, &valid));
    let mut invalid = valid;
    invalid["active"] = json!(true);
    assert!(!matches_schema(&spec, create_schema, &invalid));
    let edit_schema = &edit["requestBody"]["content"]["application/json"]["schema"];
    assert!(matches_schema(
        &spec,
        edit_schema,
        &json!({"display_name":"Staff"})
    ));
    assert!(!matches_schema(
        &spec,
        edit_schema,
        &json!({"display_name":"Staff","issuer":"https://other.example.test"})
    ));
}
