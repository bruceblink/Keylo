//! Check installation policy without contacting an installation endpoint.

use super::InstallationRequest;
use crate::startup::tests::test_config;
use serde_json::{json, Value};

fn input(platform: bool, totp: bool) -> InstallationRequest {
    let mut value: Value = json!({
        "installation_credential": "test-placeholder",
        "organization_name": "Test organization",
        "administrator": {"username": "test-admin", "password": "Valid-pass1"}
    });
    if platform {
        value["mode"] = "platform".into();
        value["deployment_mode"] = "standalone-admin".into();
        value["site_name"] = "Test site".into();
        value["public_url"] = "https://keylo.example.test".into();
    }
    if totp {
        value["totp"] = json!({"secret": "A".repeat(32), "code": "000000"});
    }
    serde_json::from_value(value).unwrap()
}

#[test]
fn administrator_mfa_policy_applies_to_each_installation_format() {
    let mut config = test_config();
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    assert_eq!(input(false, false).validate_for(&config), Ok(()));
    assert_eq!(input(true, false).validate_for(&config), Ok(()));
    config.mfa_require_for_admins = true;
    assert_eq!(input(false, false).validate_for(&config), Err("totp"));
    assert_eq!(input(true, false).validate_for(&config), Err("totp"));
    assert_eq!(input(true, true).validate_for(&config), Ok(()));
}
