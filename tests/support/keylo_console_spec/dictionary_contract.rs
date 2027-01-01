use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn dictionary_lists_declare_search_and_state_filters() {
    let spec = specification();
    for path in [
        "/platform/dictionaries",
        "/organizations/{organization_id}/dictionaries",
    ] {
        let list = &spec["paths"][path]["get"];
        let parameters: Vec<_> = list["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|parameter| resolve(&spec, parameter))
            .collect();
        let search = parameters
            .iter()
            .find(|parameter| parameter["name"] == "q")
            .unwrap();
        assert_eq!(search["schema"]["type"], "string");
        assert_eq!(search["schema"]["minLength"], 1);
        assert_eq!(search["schema"]["maxLength"], 80);
        assert_eq!(search["schema"]["x-no-control-characters"], true);
        assert_eq!(search["schema"]["x-trim-before-validation"], true);
        for name in ["enabled", "is_public"] {
            let parameter = parameters
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap();
            assert_eq!(parameter["schema"]["type"], "boolean");
        }
        assert!(list["responses"].get("400").is_some());
        assert!(list["description"]
            .as_str()
            .unwrap()
            .contains("分页总数按筛选结果计算"));
    }
}

#[test]
fn session_separates_platform_and_organization_permissions() {
    let spec = specification();
    for name in ["Session", "SelectedSession"] {
        let schema = &spec["components"]["schemas"][name];
        let session = json!({
            "session_id":"00000000-0000-4000-8000-000000000001", "is_platform_admin":true,
            "lifetime":{"server_time":1000,"idle_expires_at":1900,"absolute_expires_at":29800},
            "user":{"id":"user-1","name":"admin"}, "organizations":[],
            "active_organization_id":"org-1", "permissions":["organization.dictionaries.read"],
            "platform_permissions":["platform.dictionaries.read"], "csrf_token":"token"
        });
        assert!(matches_schema(&spec, schema, &session));
        let mut missing = session.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("platform_permissions");
        assert!(!matches_schema(&spec, schema, &missing));
        let mut invalid = session;
        invalid["platform_permissions"] = json!("platform.dictionaries.read");
        assert!(!matches_schema(&spec, schema, &invalid));
    }
}

#[test]
fn dictionary_values_are_bounded_unique_and_have_no_extra_fields() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let schema = &schemas["Dictionary"];
    let valid = json!({
        "code":"ticket_type", "name":"工单类型", "enabled":true, "is_public":false,
        "items":[{"value":"bug", "label":"缺陷", "enabled":true, "is_public":true}]
    });
    assert!(matches_schema(&spec, schema, &valid));
    for code in ["", "Upper", "1code", "bad-code", "a b", &"a".repeat(49)] {
        let mut invalid = valid.clone();
        invalid["code"] = json!(code);
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    for (field, value) in [
        ("name", json!("")),
        ("name", json!(" 名称")),
        ("name", json!("名\n称")),
        ("name", json!("名".repeat(81))),
        ("enabled", json!(1)),
        ("extra", json!(true)),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    for (field, value) in [
        ("value", json!("")),
        ("value", json!(" x")),
        ("value", json!("x\u{7f}")),
        ("value", json!("值".repeat(65))),
        ("label", json!("标".repeat(81))),
        ("is_public", json!(null)),
        ("extra", json!(false)),
    ] {
        let mut invalid = valid.clone();
        invalid["items"][0][field] = value;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    let mut duplicate = valid.clone();
    duplicate["items"] = json!([
        {"value":"bug", "label":"缺陷", "enabled":true, "is_public":true},
        {"value":"bug", "label":"故障", "enabled":false, "is_public":false}
    ]);
    assert!(!matches_schema(&spec, schema, &duplicate));
    let mut too_many = valid;
    too_many["code"] = json!("a".repeat(48));
    too_many["name"] = json!("名".repeat(80));
    too_many["items"] = json!((0..101)
        .map(|i| json!({
            "value":i.to_string(), "label":"项", "enabled":true, "is_public":true
        }))
        .collect::<Vec<_>>());
    assert!(!matches_schema(&spec, schema, &too_many));
    too_many["items"].as_array_mut().unwrap().pop();
    too_many["items"][0]["value"] = json!("值".repeat(64));
    too_many["items"][0]["label"] = json!("标".repeat(80));
    assert!(matches_schema(&spec, schema, &too_many));
}

#[test]
fn published_dictionaries_expose_only_public_fields() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["PublishedDictionary"];
    let valid =
        json!({"code":"ticket_type", "name":"工单类型", "items":[{"value":"bug","label":"缺陷"}]});
    assert!(matches_schema(&spec, schema, &valid));
    for (field, value) in [("enabled", json!(true)), ("is_public", json!(true))] {
        let mut invalid = valid.clone();
        invalid[field] = value.clone();
        assert!(!matches_schema(&spec, schema, &invalid));
        let mut invalid = valid.clone();
        invalid["items"][0][field] = value;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    for path in [
        "/public/dictionaries/{code}",
        "/organizations/{organization_id}/published-dictionaries/{code}",
    ] {
        let operation = &spec["paths"][path]["get"];
        assert!(operation.get("x-required-permission").is_none());
        let response = resolve(&spec, &operation["responses"]["200"]);
        assert_eq!(
            response["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/PublishedDictionary"
        );
    }
    assert_eq!(
        spec["paths"]["/public/dictionaries/{code}"]["get"]["security"],
        json!([])
    );
}

#[test]
fn dictionary_writes_require_idempotency_versions_and_recovery() {
    let spec = specification();
    for base in [
        "/platform/dictionaries",
        "/organizations/{organization_id}/dictionaries",
    ] {
        for (path, method, status, action) in [
            (base.to_owned(), "post", "201", "dictionary.create"),
            (
                format!("{base}/{{code}}"),
                "put",
                "200",
                "dictionary.replace",
            ),
        ] {
            let operation = &spec["paths"][&path][method];
            let headers: Vec<_> = operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|param| resolve(&spec, param))
                .collect();
            for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
                assert!(headers.iter().any(|param| param["name"] == name));
            }
            assert_eq!(
                headers.iter().any(|param| param["name"] == "If-Match"),
                method == "put"
            );
            assert_eq!(operation["requestBody"]["x-max-request-bytes"], 16384);
            assert!(operation["description"].as_str().unwrap().contains(action));
            for code in [
                status, "400", "401", "403", "409", "410", "428", "429", "503",
            ] {
                assert!(operation["responses"].get(code).is_some(), "{path}: {code}");
            }
            if method == "put" {
                assert!(operation["responses"].get("412").is_some());
                assert_eq!(operation["requestBody"]["x-code-matches-path"], "code");
            }
            let response = resolve(&spec, &operation["responses"][status]);
            assert_eq!(response["headers"]["ETag"]["required"], true);
            assert_eq!(
                response["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/Dictionary"
            );
        }
        let detail = &spec["paths"][format!("{base}/{{code}}")]["get"];
        let response = resolve(&spec, &detail["responses"]["200"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            response["headers"]["ETag"]["schema"]["pattern"],
            "^\"[0-9a-f]{64}\"$"
        );
    }
}

#[test]
fn platform_audit_uses_the_organization_audit_filters_without_organization_scope() {
    let spec = specification();
    let platform = &spec["paths"]["/platform/audit-events"]["get"];
    let organization = &spec["paths"]["/organizations/{organization_id}/audit-events"]["get"];
    assert_eq!(platform["parameters"], organization["parameters"]);
    assert_eq!(platform["x-required-permission"], "platform.audit.read");
    let event = &spec["components"]["schemas"]["PlatformAuditEvent"];
    let valid = json!({"id":"event-1", "actor_id":"user-1", "action":"dictionary.create",
        "target_type":"dictionary", "target_id":"ticket_type", "result":"success",
        "occurred_at":"2026-12-26T12:00:00Z", "request_id":"req-1", "operation_id":"0195b4e2-0000-7000-8000-000000000001"});
    assert!(matches_schema(&spec, event, &valid));
    let mut invalid = valid;
    invalid["organization_id"] = json!("org-1");
    assert!(!matches_schema(&spec, event, &invalid));
}
