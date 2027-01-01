use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn session_policy_and_activity_contracts() {
    let spec = specification();
    let policy = &spec["paths"]["/platform/session-policy"];
    assert_eq!(
        policy["get"]["x-required-permission"],
        "platform.parameters.read"
    );
    assert_eq!(
        policy["put"]["x-required-permission"],
        "platform.parameters.write"
    );
    assert_eq!(policy["get"]["x-platform-admin-required"], true);
    assert_eq!(policy["put"]["x-platform-admin-required"], true);
    let headers: Vec<_> = policy["put"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p))
        .collect();
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        assert!(headers.iter().any(|p| p["name"] == name));
    }
    for status in [
        "400", "401", "403", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(policy["put"]["responses"].get(status).is_some(), "{status}");
    }
    let update = &spec["components"]["schemas"]["SessionPolicyUpdate"];
    let valid = json!({"admin_idle_minutes":15,"admin_absolute_minutes":480,
        "user_idle_minutes":30,"user_absolute_minutes":1440});
    assert!(matches_schema(&spec, update, &valid));
    for (field, value) in [
        ("admin_idle_minutes", json!(4)),
        ("user_idle_minutes", json!(121)),
        ("admin_absolute_minutes", json!(14)),
        ("user_absolute_minutes", json!(1441)),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, update, &invalid));
    }
    let activity = &spec["paths"]["/session/activity"]["post"];
    assert_eq!(activity["operationId"], "recordSessionActivity");
    assert!(activity["responses"].get("401").is_some());
    assert!(matches_schema(
        &spec,
        &spec["components"]["schemas"]["SessionActivityRequest"],
        &json!({})
    ));
    assert!(!matches_schema(
        &spec,
        &spec["components"]["schemas"]["SessionActivityRequest"],
        &json!({"extra":1})
    ));
}

#[test]
fn session_writes_require_origin_and_bound_browser_state() {
    let spec = specification();
    for (path, method) in [
        ("/session", "post"),
        ("/session", "delete"),
        ("/session/verification", "post"),
        ("/session/step-up", "post"),
        ("/session/organization", "put"),
    ] {
        let operation = &spec["paths"][path][method];
        let origin = resolve(&spec, &operation["parameters"][0]);
        assert_eq!(origin["name"], "Origin");
        assert_eq!(origin["required"], true);
        assert!(operation["responses"].get("429").is_some());
        assert!(operation["responses"].get("503").is_some());
    }
}

#[test]
fn verification_errors_distinguish_wrong_codes_from_expired_state() {
    let spec = specification();
    for path in ["/session/verification", "/session/step-up"] {
        let response = resolve(&spec, &spec["paths"][path]["post"]["responses"]["401"]);
        let examples = &response["content"]["application/json"]["examples"];
        assert_eq!(
            examples["invalidCode"]["value"]["code"],
            "invalid_credentials"
        );
        assert_eq!(examples["expired"]["value"]["code"], "unauthenticated");
    }
}

#[test]
fn verification_accepts_only_bound_requests_and_six_ascii_digits() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    for name in ["LoginVerification", "StepUpRequest"] {
        let schema = &schemas[name];
        assert!(matches_schema(
            &spec,
            schema,
            &json!({"verification_id":"id-1","code":"000000"})
        ));
        for code in ["12345", "1234567", "１２３４５６", "12a456"] {
            assert!(!matches_schema(
                &spec,
                schema,
                &json!({"verification_id":"id-1","code":code})
            ));
        }
        assert!(!matches_schema(
            &spec,
            schema,
            &json!({"verification_id":"x".repeat(129),"code":"000000"})
        ));
        assert!(!matches_schema(
            &spec,
            schema,
            &json!({
                "verification_id":"id-1", "code":"000000", "organization_id":"other"
            })
        ));
    }
    assert_eq!(schemas["StepUp"]["properties"]["expires_in"]["const"], 300);
}

#[test]
fn organization_selection_requires_a_bounded_identifier() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["OrganizationSelection"];
    assert!(matches_schema(
        &spec,
        schema,
        &json!({"organization_id":"org-1"})
    ));
    for id in [String::new(), " org-1".to_owned(), "用".repeat(86)] {
        assert!(!matches_schema(
            &spec,
            schema,
            &json!({"organization_id":id})
        ));
    }
}

#[test]
fn login_does_not_apply_new_password_complexity_rules() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["LoginRequest"];
    assert!(matches_schema(
        &spec,
        schema,
        &json!({"username":"user","password":"x"})
    ));
    for (username, password) in [
        (" user".to_owned(), "x".to_owned()),
        ("用".repeat(86), "x".to_owned()),
        ("user".to_owned(), "用".repeat(25)),
        ("user".to_owned(), String::new()),
    ] {
        assert!(!matches_schema(
            &spec,
            schema,
            &json!({"username":username,"password":password})
        ));
    }
}
