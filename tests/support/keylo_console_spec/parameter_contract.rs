use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn parameters_match_their_key_and_native_json_type() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["Parameter"];
    for (key, kind, value, invalid) in [
        (
            "workbench.welcome_message",
            "string",
            json!(""),
            json!(false),
        ),
        (
            "workbench.announcement_limit",
            "integer",
            json!(5),
            json!("5"),
        ),
        ("workbench.show_activity", "boolean", json!(true), json!(1)),
    ] {
        let parameter = json!({"key":key,"value_type":kind,"value":value,
            "default_value":value,"overridable":true,"overridden":false});
        assert!(matches_schema(&spec, schema, &parameter));
        for field in ["value", "default_value"] {
            let mut wrong = parameter.clone();
            wrong[field] = invalid.clone();
            assert!(!matches_schema(&spec, schema, &wrong));
            wrong[field] = json!(null);
            assert!(!matches_schema(&spec, schema, &wrong));
        }
        let mut missing = parameter.clone();
        missing.as_object_mut().unwrap().remove("overridden");
        assert!(!matches_schema(&spec, schema, &missing));
        let mut extra = parameter.clone();
        extra["secret"] = json!("unexpected");
        assert!(!matches_schema(&spec, schema, &extra));
        let mut wrong_key = parameter.clone();
        wrong_key["key"] = json!("unknown");
        assert!(!matches_schema(&spec, schema, &wrong_key));
        let mut wrong_type = parameter;
        wrong_type["value_type"] = json!("other");
        assert!(!matches_schema(&spec, schema, &wrong_type));
    }
}

#[test]
fn parameter_values_enforce_text_and_integer_boundaries() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["Parameter"];
    let make = |key: &str, kind: &str, value: serde_json::Value| {
        json!({"key":key,"value_type":kind,"value":value,"default_value":value,
            "overridable":true,"overridden":false})
    };
    for value in ["".to_owned(), "字".repeat(120)] {
        assert!(matches_schema(
            &spec,
            schema,
            &make("workbench.welcome_message", "string", json!(value))
        ));
    }
    for value in [
        "字".repeat(121),
        " hello".into(),
        "hello ".into(),
        "a\nb".into(),
    ] {
        assert!(!matches_schema(
            &spec,
            schema,
            &make("workbench.welcome_message", "string", json!(value))
        ));
    }
    for value in [1, 10] {
        assert!(matches_schema(
            &spec,
            schema,
            &make("workbench.announcement_limit", "integer", json!(value))
        ));
    }
    for value in [json!(0), json!(11), json!(1.5), json!(true)] {
        assert!(!matches_schema(
            &spec,
            schema,
            &make("workbench.announcement_limit", "integer", value)
        ));
    }
    for value in [false, true] {
        assert!(matches_schema(
            &spec,
            schema,
            &make("workbench.show_activity", "boolean", json!(value))
        ));
    }
}

#[test]
fn parameter_updates_distinguish_reset_from_missing_or_invalid_values() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let platform = &schemas["PlatformParameterUpdate"];
    let organization = &schemas["OrganizationParameterUpdate"];
    for value in [json!(""), json!(1), json!(10), json!(true), json!(false)] {
        assert!(matches_schema(
            &spec,
            platform,
            &json!({"value":value,"overridable":true})
        ));
        assert!(matches_schema(&spec, organization, &json!({"value":value})));
    }
    assert!(matches_schema(&spec, organization, &json!({"value":null})));
    assert!(!matches_schema(
        &spec,
        platform,
        &json!({"value":null,"overridable":true})
    ));
    for invalid in [
        json!({}),
        json!({"value":11}),
        json!({"value":1.5}),
        json!({"value":[]}),
        json!({"value":true,"overridable":true}),
    ] {
        assert!(!matches_schema(&spec, organization, &invalid));
    }
    for invalid in [
        json!({"value":true}),
        json!({"overridable":true}),
        json!({"value":true,"overridable":1}),
        json!({"value":true,"overridable":true,"extra":1}),
    ] {
        assert!(!matches_schema(&spec, platform, &invalid));
    }
}

#[test]
fn parameter_routes_require_scoped_permissions_and_write_recovery() {
    let spec = specification();
    for base in [
        "/platform/parameters",
        "/organizations/{organization_id}/parameters",
    ] {
        let list = &spec["paths"][base]["get"];
        let query: Vec<_> = list["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|param| resolve(&spec, param)["name"].as_str().unwrap())
            .collect();
        assert_eq!(query, ["page", "page_size", "q"]);
        let path = format!("{base}/{{key}}");
        let detail = &spec["paths"][&path]["get"];
        let write = &spec["paths"][&path]["put"];
        for operation in [detail, write] {
            let response = resolve(&spec, &operation["responses"]["200"]);
            assert_eq!(response["headers"]["ETag"]["required"], true);
            assert_eq!(
                response["headers"]["ETag"]["schema"]["pattern"],
                "^\"[0-9a-f]{64}\"$"
            );
            assert_eq!(
                response["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/Parameter"
            );
        }
        let headers: Vec<_> = write["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|param| resolve(&spec, param))
            .collect();
        for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
            let param = headers.iter().find(|param| param["name"] == name).unwrap();
            assert_eq!(param["required"], name != "X-Step-Up-Proof");
        }
        for status in [
            "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
        ] {
            assert!(write["responses"].get(status).is_some(), "{path}: {status}");
        }
        assert_eq!(write["requestBody"]["x-value-type-matches-key"], true);
        assert!(write["description"]
            .as_str()
            .unwrap()
            .contains("parameter.replace"));
    }
    let org = &spec["paths"]["/organizations/{organization_id}/parameters/{key}"]["put"];
    assert!(org["description"]
        .as_str()
        .unwrap()
        .contains("parameter.reset"));
}

#[test]
fn parameter_audit_events_do_not_expose_values() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let event = json!({"id":"event-1","actor_id":"user-1","action":"parameter.replace",
        "target_type":"parameter","target_id":"workbench.show_activity","result":"success",
        "occurred_at":"2026-12-26T12:00:00Z","request_id":"req-1",
        "operation_id":"0195b4e2-0000-7000-8000-000000000001"});
    for name in ["PlatformAuditEvent", "AuditEvent"] {
        let mut valid = event.clone();
        if name == "AuditEvent" {
            valid["organization_id"] = json!("org-1");
        }
        assert!(matches_schema(&spec, &schemas[name], &valid));
        for field in ["value", "default_value"] {
            let mut invalid = valid.clone();
            invalid[field] = json!(true);
            assert!(!matches_schema(&spec, &schemas[name], &invalid));
        }
    }
}
