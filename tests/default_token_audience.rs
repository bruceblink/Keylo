use keylo::config::Config;
use keylo::models::{Claims, Keys, OidcAccessTokenClaims};
use std::sync::OnceLock;

fn claims(config: &Config, audience: &str) -> Claims {
    let now = chrono::Utc::now().timestamp();
    Claims {
        credential_version: None,
        sub: "user:synthetic".to_owned(),
        uid: Some("synthetic".to_owned()),
        principal_id: None,
        principal_type: Some("user".to_owned()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        password_change_required: false,
        iss: config.jwt_issuer.clone(),
        aud: audience.to_owned(),
        scope: vec!["read".to_owned()],
        role: vec!["user".to_owned()],
        token_type: "access".to_owned(),
        exp: now + 300,
        iat: now,
        jti: "synthetic-jti".to_owned(),
    }
}

fn signing_config() -> Config {
    static TEST_KEYS: OnceLock<()> = OnceLock::new();
    TEST_KEYS.get_or_init(|| {
        keylo::config::load_dotenv();
        std::env::remove_var("JWT_AUDIENCES");
        let (private, public) = keylo::config::generate_rsa_key_pair().expect("generate test keys");
        std::env::set_var("JWT_PRIVATE_KEY_PEM", private);
        std::env::set_var("JWT_PUBLIC_KEY_PEM", public);
    });
    Config::default()
}

#[test]
fn default_audiences_accept_keylo_and_crawler_but_reject_the_old_default() {
    let config = signing_config();
    assert_eq!(config.jwt_audiences, ["keylo", "crawler"]);
    let keys = Keys::from_config(&config).expect("load test keys");
    for (audience, accepted) in [("keylo", true), ("crawler", true), ("admin-backend", false)] {
        let token = keys
            .sign_token(&claims(&config, audience))
            .expect("sign test claims");
        assert_eq!(
            keys.decode_token(&token).is_ok(),
            accepted,
            "audience {audience}"
        );
    }
}

#[test]
fn explicit_resource_audiences_and_oidc_client_audiences_remain_independent() {
    let mut config = signing_config();
    config.jwt_audiences = vec!["inventory-svc".to_owned()];
    let keys = Keys::from_config(&config).expect("load test keys");
    let token = keys
        .sign_token(&claims(&config, "inventory-svc"))
        .expect("sign resource claims");
    assert!(keys.decode_token(&token).is_ok());
    let now = chrono::Utc::now().timestamp();
    let oidc = OidcAccessTokenClaims {
        iss: config.jwt_issuer.clone(),
        sub: "synthetic-subject".to_owned(),
        aud: "relying-party".to_owned(),
        exp: now + 300,
        iat: now,
        jti: "synthetic-oidc-jti".to_owned(),
        scope: "openid".to_owned(),
        token_type: "access_token".to_owned(),
        organization_id: None,
    };
    let token = keys.sign_token(&oidc).expect("sign OIDC claims");
    let decoded = keys
        .decode_oidc_access_token(&token, &config.jwt_issuer)
        .expect("decode OIDC token");
    assert_eq!(decoded.aud, "relying-party");
}
