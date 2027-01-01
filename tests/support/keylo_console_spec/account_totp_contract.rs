use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn totp_contract_requires_browser_protection_and_bounded_inputs() {
    let spec = specification();
    for path in [
        "/account/totp/enroll",
        "/account/totp/verify",
        "/account/totp/disable",
    ] {
        let op = &spec["paths"][path]["post"];
        assert_eq!(resolve(&spec, &op["parameters"][0])["name"], "Origin");
        assert_eq!(op["security"], json!([{"sessionCookie":[],"csrfToken":[]}]));
        for status in ["400", "401", "403", "409", "429", "503"] {
            assert!(op["responses"].get(status).is_some(), "{path} {status}");
        }
    }
    let schemas = &spec["components"]["schemas"];
    let verify = &schemas["AccountTotpVerify"];
    let valid = json!({"enrollment_id":"a".repeat(43),"code":"012345"});
    assert!(matches_schema(&spec, verify, &valid));
    for invalid in [
        json!({"enrollment_id":"a".repeat(42),"code":"012345"}),
        json!({"enrollment_id":"a".repeat(43),"code":"１２３４５６"}),
        json!({"enrollment_id":"a".repeat(43),"code":"012345","user_id":"other"}),
    ] {
        assert!(!matches_schema(&spec, verify, &invalid));
    }
    assert!(!matches_schema(
        &spec,
        &schemas["AccountTotpPassword"],
        &json!({"password":"a".repeat(73)})
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["AccountTotpDisable"],
        &json!({"password":"x"})
    ));
}
