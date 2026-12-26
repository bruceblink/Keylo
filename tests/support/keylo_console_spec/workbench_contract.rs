use super::{matches_schema, resolve, specification};
use serde_json::{json, Value};

fn workbench(scope: &str) -> Value {
    let mut result = json!({
        "scope":scope, "welcome_message":"", "announcement_limit":5, "show_activity":true,
        "counts":{}, "announcements":[], "recent_activity":[]
    });
    if scope == "organization" {
        result["organization_id"] = json!("org-1");
    }
    result
}

fn activity() -> Value {
    json!({"id":"event-1","action":"parameter.replace","result":"success",
        "target_type":"parameter","target_id":"workbench.show_activity",
        "occurred_at":"2026-12-26T12:00:00Z",
        "operation_id":"0195b4e2-0000-7000-8000-000000000001"})
}

fn announcement() -> Value {
    json!({"id":"announcement-1","scope":"platform","title":"通知","body":"正文",
        "published_at":"2026-12-26T12:00:00Z","starts_at":null,"ends_at":null})
}

#[test]
fn workbench_scopes_and_counts_have_distinct_fields() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["Workbench"];
    let platform = workbench("platform");
    let organization = workbench("organization");
    assert!(matches_schema(&spec, schema, &platform));
    assert!(matches_schema(&spec, schema, &organization));
    let mut invalid = platform.clone();
    invalid["organization_id"] = json!("org-1");
    assert!(!matches_schema(&spec, schema, &invalid));
    let mut invalid = organization.clone();
    invalid.as_object_mut().unwrap().remove("organization_id");
    assert!(!matches_schema(&spec, schema, &invalid));
    let mut invalid = platform;
    invalid["counts"] = json!({"members":0});
    assert!(!matches_schema(&spec, schema, &invalid));
    let mut valid = organization;
    valid["counts"] = json!({"members":0,"dictionaries":2,"parameters":3,"announcements":1});
    assert!(matches_schema(&spec, schema, &valid));
    for value in [json!(-1), json!(1.5), json!(true), json!(null)] {
        let mut invalid = valid.clone();
        invalid["counts"]["members"] = value;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    valid["counts"]["hidden"] = json!(1);
    assert!(!matches_schema(&spec, schema, &valid));
}

#[test]
fn workbench_obeys_parameter_limits_and_exposes_only_reader_fields() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["Workbench"];
    let mut valid = workbench("organization");
    valid["announcements"] = json!([announcement()]);
    valid["recent_activity"] = json!([activity()]);
    assert!(matches_schema(&spec, schema, &valid));
    for field in ["request_id", "body", "role_change"] {
        let mut invalid = valid.clone();
        invalid["recent_activity"][0][field] = json!("private");
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    let mut invalid = valid.clone();
    invalid["recent_activity"][0]["result"] = json!("denied");
    assert!(!matches_schema(&spec, schema, &invalid));
    for (field, value) in [
        ("action", "invitation.accept"),
        ("target_type", "installation"),
    ] {
        let mut invalid = valid.clone();
        invalid["recent_activity"][0][field] = json!(value);
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    invalid = valid.clone();
    invalid["show_activity"] = json!(false);
    assert!(!matches_schema(&spec, schema, &invalid));
    invalid["recent_activity"] = json!([]);
    assert!(matches_schema(&spec, schema, &invalid));
    invalid["announcements"] = json!([announcement(), announcement()]);
    invalid["announcement_limit"] = json!(1);
    assert!(!matches_schema(&spec, schema, &invalid));
    for limit in [0, 11] {
        invalid["announcement_limit"] = json!(limit);
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    valid["recent_activity"] = json!((0..5).map(|_| activity()).collect::<Vec<_>>());
    assert!(matches_schema(&spec, schema, &valid));
    valid["recent_activity"] = json!((0..6).map(|_| activity()).collect::<Vec<_>>());
    assert!(!matches_schema(&spec, schema, &valid));
    valid["recent_activity"] = json!([]);
    valid["announcements"][0]["status"] = json!("published");
    assert!(!matches_schema(&spec, schema, &valid));
}

#[test]
fn workbench_routes_use_session_and_reject_unknown_queries() {
    let spec = specification();
    for (path, scope) in [
        ("/workbench", "session"),
        ("/organizations/{organization_id}/workbench", "organization"),
    ] {
        let op = &spec["paths"][path]["get"];
        assert_eq!(op["x-access-scope"], scope);
        assert_eq!(op["security"], json!([{"sessionCookie":[]}]));
        assert!(op.get("x-required-permission").is_none());
        assert!(op.get("parameters").is_none());
        for status in ["200", "400", "401", "403", "404", "429", "503"] {
            assert!(op["responses"].get(status).is_some(), "{path}: {status}");
        }
        let response = resolve(&spec, &op["responses"]["200"]);
        assert_eq!(
            response["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/Workbench"
        );
        let example = &response["content"]["application/json"]["example"];
        assert_eq!(example["scope"], scope.replace("session", "platform"));
        assert_eq!(
            example.get("organization_id").is_some(),
            scope == "organization"
        );
    }
}
