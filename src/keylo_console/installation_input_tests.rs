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

#[test]
fn k31_saas_install_rejects_legacy_organization_only_request() {
    let mut config = test_config();
    config.mode = crate::config::KeyloMode::SaasPlatform;
    config.mfa_require_for_admins = false;
    assert_eq!(input(false, false).validate_for(&config), Err("mode"));
}

#[tokio::test]
async fn legacy_saas_client_needs_upgrade_before_database_access() {
    let mut config = test_config();
    config.mode = crate::config::KeyloMode::SaasPlatform;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
    pool.close().await;
    for require_mfa in [false, true] {
        config.mfa_require_for_admins = require_mfa;
        let result = super::super::install(&pool, &config, input(false, false), "legacy").await;
        assert!(matches!(
            result,
            Err(super::super::InstallError::ClientUpgradeRequired)
        ));
    }
}

#[test]
fn k31_saas_install_uses_only_operator_name() {
    let mut config = test_config();
    config.mode = crate::config::KeyloMode::SaasPlatform;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    let mut request = input(true, true);
    request.deployment_mode = Some("saas-platform".into());
    request.organization_name = None;
    assert_eq!(request.validate_for(&config), Ok(()));
}

#[test]
fn k31_saas_install_does_not_reinterpret_old_customer_field() {
    let mut config = test_config();
    config.mode = crate::config::KeyloMode::SaasPlatform;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    let mut request = input(true, true);
    request.deployment_mode = Some("saas-platform".into());
    assert_eq!(request.validate_for(&config), Err("organization_name"));
}
