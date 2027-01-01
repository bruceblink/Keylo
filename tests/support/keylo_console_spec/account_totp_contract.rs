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

#[test]
fn recovery_operations_separate_session_and_preauth_permissions() {
    let spec = specification();
    let paths = &spec["paths"];
    let count = &paths["/account/totp/recovery-codes"]["get"];
    assert_eq!(count["security"], json!([{"sessionCookie":[]}]));
    let regenerate = &paths["/account/totp/recovery-codes"]["post"];
    assert_eq!(
        regenerate["security"],
        json!([{"sessionCookie":[],"csrfToken":[]}])
    );
    for path in ["/account/totp/rebind", "/account/totp/rebind/confirm"] {
        let operation = &paths[path]["post"];
        assert_eq!(
            operation["security"],
            json!([{"preauthCookie":[],"csrfToken":[]},{"sessionCookie":[],"csrfToken":[]}])
        );
        assert_eq!(
            resolve(&spec, &operation["parameters"][0])["name"],
            "Origin"
        );
        for status in ["400", "403", "409", "429", "503"] {
            assert!(operation["responses"].get(status).is_some());
        }
    }
    assert!(paths["/account/totp/rebind/confirm"]["post"]["responses"]
        .get("410")
        .is_some());
}

#[test]
fn recovery_contract_requires_explicit_opt_in_and_exactly_one_proof() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let enable = &schemas["AccountTotpEnable"];
    let id = "a".repeat(43);
    assert!(matches_schema(
        &spec,
        enable,
        &json!({"enrollment_id":id,"code":"012345","recovery_codes":true})
    ));
    for value in [
        json!({ "enrollment_id":id,"code":"012345" }),
        json!({ "enrollment_id":id,"code":"012345","recovery_codes":false }),
    ] {
        assert!(!matches_schema(&spec, enable, &value));
    }
    let rebind = &schemas["AccountTotpRebind"];
    assert!(matches_schema(
        &spec,
        rebind,
        &json!({"username":"user","password":"pass","code":"012345"})
    ));
    assert!(matches_schema(
        &spec,
        rebind,
        &json!({"username":"user","password":"pass","recovery_code":"example"})
    ));
    for value in [
        json!({"username":"user","password":"pass"}),
        json!({"username":"user","password":"pass","code":"012345","recovery_code":"example"}),
        json!({"username":"user","password":"pass","code":"abcdef"}),
    ] {
        assert!(!matches_schema(&spec, rebind, &value));
    }
}

#[test]
fn recovery_responses_expose_only_counts_or_one_time_code_lists() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let codes: Vec<_> = (0..10)
        .map(|n| format!("{n:08x}-00000000-00000000-00000000"))
        .collect();
    assert!(matches_schema(
        &spec,
        &schemas["AccountTotpVerified"],
        &json!({"enabled":true,"recovery_codes":codes})
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["AccountTotpVerified"],
        &json!({"enabled":true})
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["AccountTotpRecoveryCodeList"],
        &json!(vec!["00000000-00000000-00000000-00000000"; 10])
    ));
    assert!(matches_schema(
        &spec,
        &schemas["AccountTotpRecoveryCount"],
        &json!({"remaining":0})
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["AccountTotpRecoveryCount"],
        &json!({"remaining":11})
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["AccountTotpRecoveryCount"],
        &json!({"remaining":1,"recovery_codes":codes})
    ));
    assert!(matches_schema(
        &spec,
        &schemas["InstallationResult"],
        &json!({"organization_id":null,"administrator_id":"user-1"})
    ));
}
