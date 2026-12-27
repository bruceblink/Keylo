//! 核对本人资料的字段、会话范围和写入保护。

use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn profile_operations_use_session_and_strong_versions() {
    let spec = specification();
    let path = &spec["paths"]["/account/profile"];
    for method in ["get", "put"] {
        let op = &path[method];
        assert_eq!(op["x-access-scope"], "session");
        assert!(op.get("x-required-permission").is_none());
        let response = resolve(&spec, &op["responses"]["200"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            response["headers"]["Cache-Control"]["schema"]["const"],
            "no-store"
        );
    }
    let put = &path["put"];
    let parameters: Vec<_> = put["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter))
        .collect();
    for name in ["Origin", "If-Match", "Idempotency-Key"] {
        assert!(parameters
            .iter()
            .any(|p| p["name"] == name && p["required"] == true));
    }
    assert!(parameters
        .iter()
        .any(|p| p["name"] == "X-Step-Up-Proof" && p["required"] == false));
    for status in [
        "400", "401", "403", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(put["responses"].get(status).is_some());
    }
}

#[test]
fn profile_schemas_exclude_other_accounts_and_secrets() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let update = &schemas["MyProfileUpdate"];
    for input in [
        json!({"display_name":null}),
        json!({"display_name":"开发者"}),
        json!({"display_name":"名".repeat(100)}),
    ] {
        assert!(matches_schema(&spec, update, &input), "{input}");
    }
    for input in [
        json!({}),
        json!({"display_name":""}),
        json!({"display_name":"  "}),
        json!({"display_name":"x\ny"}),
        json!({"display_name":"名".repeat(101)}),
        json!({"display_name":"name","user_id":"other"}),
        json!({"display_name":123}),
    ] {
        assert!(!matches_schema(&spec, update, &input), "{input}");
    }
    let profile = json!({"user_id":"user-1","username":"admin","display_name":null,
        "email_verified":true,"totp_enabled":false,"passkey_enabled":false,
        "created_at":"2026-12-27T00:00:00Z"});
    assert!(matches_schema(&spec, &schemas["MyProfile"], &profile));
    let mut private = profile;
    private["email"] = json!("private@example.test");
    assert!(!matches_schema(&spec, &schemas["MyProfile"], &private));
    assert!(!matches_schema(
        &spec,
        &schemas["MyProfileResult"],
        &json!({"user_id":"user-1","display_name":"name"})
    ));
}
