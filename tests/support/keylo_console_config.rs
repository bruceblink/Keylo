//! Explicit test configuration. Do not read environment variables or dotenv.

use anyhow::Result;
use keylo::config::{generate_rsa_key_pair, Config, KeyloMode};
use uuid::Uuid;

pub(crate) fn configuration(credential: &str, origin: &str) -> Result<Config> {
    let (private, public) = generate_rsa_key_pair()
        .map_err(|_| anyhow::anyhow!("could not generate test signing keys"))?;
    // AppState checks the key recovery marker. This path is never created.
    let path = std::env::temp_dir()
        .join(format!("keylo-console-test-{}", Uuid::new_v4().simple()))
        .to_string_lossy()
        .into_owned();
    Ok(Config {
        jwt_issuer: "keylo-console-test".into(),
        jwt_key_id: "test-key".into(),
        jwt_inline_key_overrides: true,
        jwt_audiences: vec!["keylo-console-test".into()],
        jwt_private_key_pem: private,
        jwt_public_key_pem: public,
        jwt_private_key_path: path.clone(),
        jwt_public_key_path: path.clone(),
        jwt_passive_public_key_pem: None,
        jwt_passive_private_key_pem: None,
        jwt_passive_key_id: None,
        jwt_passive_key_expires_at: None,
        jwt_key_id_path: path.clone(),
        jwt_passive_key_id_path: path.clone(),
        jwt_passive_key_expires_at_path: path.clone(),
        jwt_passive_private_key_path: path.clone(),
        jwt_passive_public_key_path: path.clone(),
        jwt_key_overlap_seconds: 300,
        jwt_keys_generated: false,
        database_url: "postgresql://configured.invalid/test".into(),
        server_addr: "127.0.0.1".into(),
        server_port: 0,
        oidc_public_issuer: None,
        oidc_metadata_cache_capacity: 16,
        oidc_metadata_cache_ttl_seconds: 60,
        allow_insecure_internal_http: false,
        mfa_secret_key: None,
        provider_credential_keyring: None,
        mfa_require_for_admins: false,
        environment: "test".into(),
        mode: KeyloMode::StandaloneAdmin,
        token_expiry_seconds: 3600,
        refresh_token_expiry_seconds: 86400,
        session_policy: "multi_session".into(),
        max_failed_login_attempts: 5,
        login_lockout_seconds: 300,
        auth_rate_limit_window_seconds: 60,
        auth_rate_limit_max_requests: 100,
        auth_global_rate_limit_max_requests: 1000,
        mail_provider: "disabled".into(),
        account_email_enabled: false,
        smtp_host: None,
        smtp_port: 587,
        smtp_username: None,
        smtp_password: None,
        smtp_from: None,
        resend_api_key: None,
        resend_from: None,
        resend_api_url: "https://api.resend.com/emails".into(),
        smtp_tls_mode: "starttls".into(),
        smtp_timeout_seconds: 10,
        trust_proxy_headers: false,
        cors_allowed_origins: vec![origin.into()],
        installation_credential: Some(credential.into()),
        admin_client_id: None,
        admin_client_secret: None,
        security_state_namespace: "keylo-console-test".into(),
        audit_log_retention_days: 30,
        service_token_expiry_seconds: 3600,
        enable_super_admin_bootstrap: false,
        super_admin_username: None,
        super_admin_email: None,
        super_admin_password: None,
        log_to_file: false,
        log_dir: path.clone(),
        log_file_prefix: "keylo-console-test".into(),
        http_log_body_max_bytes: 0,
        allow_in_memory_fallback: false,
        enable_setup_wizard: true,
        setup_keys_dir: path,
    })
}
