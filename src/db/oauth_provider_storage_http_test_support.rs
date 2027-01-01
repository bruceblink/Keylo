use super::*;
use axum_test::TestServer;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::sync::Arc;

const HTTP_FIRST_SECRET: &str = "synthetic-http-first";
const HTTP_REPLACEMENT_SECRET: &str = "synthetic-http-replacement";
const STORAGE_ADMIN_CLIENT_ID: &str = "storage-admin";
const STORAGE_ADMIN_CLIENT_SECRET: &str = "synthetic-admin-secret";

struct StorageHttpFixture {
    server: TestServer,
    human_username: String,
    human_password: String,
}

pub(super) async fn exercise_authenticated_http_storage(
    pool: &PgPool,
    url: &str,
    keyring: &ProviderKeyring,
) {
    let fixture = start_storage_http_fixture(url).await;
    let machine_bearer = machine_bearer(&fixture.server).await;
    let id = create_http_provider(&fixture.server, pool, keyring, &machine_bearer).await;
    assert_machine_put_is_forbidden(&fixture.server, pool, keyring, &id, &machine_bearer).await;
    let human_bearer = human_bearer(
        &fixture.server,
        &fixture.human_username,
        &fixture.human_password,
    )
    .await;
    let updated = replace_http_secret_as_human(
        &fixture.server,
        pool,
        keyring,
        &fixture.human_username,
        &human_bearer,
        &id,
    )
    .await;
    assert_http_readback(&fixture.server, &id, &machine_bearer, &updated).await;
    drop(fixture.server);
    println!("PASS activated database startup rejects absent keyring; authenticated HTTP creation/replacement/list/detail persist encrypted credentials and preserve response shape");
}

async fn start_storage_http_fixture(url: &str) -> StorageHttpFixture {
    let human_username = format!("oauth-storage-admin-{}", Uuid::new_v4().simple());
    let human_password = format!("OAuthStorageHuman#{}", Uuid::new_v4().simple());
    let mut config = crate::config::Config {
        environment: "test".to_owned(),
        database_url: url.to_owned(),
        mail_provider: "disabled".to_owned(),
        account_email_enabled: false,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(human_username.clone()),
        super_admin_email: Some(format!("{human_username}@example.test")),
        super_admin_password: Some(human_password.clone()),
        mfa_require_for_admins: true,
        provider_credential_keyring: None,
        ..Default::default()
    };
    assert!(crate::startup::init_app_router_with_db_and_admin(
        config.clone(),
        url,
        STORAGE_ADMIN_CLIENT_ID,
        STORAGE_ADMIN_CLIENT_SECRET,
    )
    .await
    .is_err());
    config.provider_credential_keyring = Some(Arc::new(ring(7, "active")));
    let app = crate::startup::init_app_router_with_db_and_admin(
        config,
        url,
        STORAGE_ADMIN_CLIENT_ID,
        STORAGE_ADMIN_CLIENT_SECRET,
    )
    .await
    .unwrap();
    StorageHttpFixture {
        server: TestServer::new(app),
        human_username,
        human_password,
    }
}

async fn machine_bearer(server: &TestServer) -> String {
    let response = server
        .post("/v1/admin/token")
        .json(&serde_json::json!({
            "client_id": STORAGE_ADMIN_CLIENT_ID,
            "client_secret": STORAGE_ADMIN_CLIENT_SECRET
        }))
        .await;
    response.assert_status_ok();
    format!(
        "Bearer {}",
        response.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
    )
}

async fn human_bearer(server: &TestServer, username: &str, password: &str) -> String {
    let response = server
        .post("/v1/auth/token")
        .json(&serde_json::json!({
            "client_id": username,
            "client_secret": password
        }))
        .await;
    response.assert_status_ok();
    format!(
        "Bearer {}",
        response.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("named human login returns an access token")
    )
}

async fn create_http_provider(
    server: &TestServer,
    pool: &PgPool,
    keyring: &ProviderKeyring,
    machine_bearer: &str,
) -> String {
    let response = server
        .post("/api/oauth/providers")
        .add_header("Authorization", machine_bearer)
        .json(&serde_json::json!({
            "name":"http-encrypted","client_id":"synthetic-client","client_secret":HTTP_FIRST_SECRET,
            "authorization_url":"https://idp.example.test/auth","token_url":"https://idp.example.test/token",
            "user_info_url":"https://idp.example.test/user","scope":"profile","redirect_url":"https://keylo.example.test/callback"
        }))
        .await;
    response.assert_status_ok();
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"].as_object().unwrap().len(), 11);
    assert!(!body.to_string().contains(HTTP_FIRST_SECRET));
    let id = body["data"]["id"].as_str().unwrap();
    let value = stored(pool, id).await;
    assert_eq!(value.0, ENCRYPTED_FORMAT);
    assert_eq!(
        keyring.decrypt(LegacyOAuth, id, &value.1).unwrap().expose(),
        HTTP_FIRST_SECRET
    );
    id.to_owned()
}

async fn assert_machine_put_is_forbidden(
    server: &TestServer,
    pool: &PgPool,
    keyring: &ProviderKeyring,
    id: &str,
    machine_bearer: &str,
) {
    let response = server
        .put(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", machine_bearer)
        .json(&serde_json::json!({"client_secret":HTTP_REPLACEMENT_SECRET}))
        .await;
    assert_eq!(response.status_code(), 403);
    assert_eq!(
        response.json::<serde_json::Value>()["error"],
        "insufficient_role"
    );
    let value = stored(pool, id).await;
    assert_eq!(value.0, ENCRYPTED_FORMAT);
    assert_eq!(
        keyring.decrypt(LegacyOAuth, id, &value.1).unwrap().expose(),
        HTTP_FIRST_SECRET
    );
}

async fn replace_http_secret_as_human(
    server: &TestServer,
    pool: &PgPool,
    keyring: &ProviderKeyring,
    username: &str,
    human_bearer: &str,
    id: &str,
) -> serde_json::Value {
    let without_factor = server
        .put(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", human_bearer)
        .json(&serde_json::json!({"client_secret":HTTP_REPLACEMENT_SECRET}))
        .await;
    assert_eq!(without_factor.status_code(), 403);
    assert_eq!(
        without_factor.json::<serde_json::Value>()["error"],
        "mfa_enrollment_required"
    );
    record_test_only_recent_mfa(pool, username, human_bearer).await;
    let response = server
        .put(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", human_bearer)
        .json(&serde_json::json!({"client_secret":HTTP_REPLACEMENT_SECRET}))
        .await;
    response.assert_status_ok();
    let updated: serde_json::Value = response.json();
    assert_eq!(updated["data"].as_object().unwrap().len(), 11);
    assert!(!updated.to_string().contains(HTTP_REPLACEMENT_SECRET));
    let value = stored(pool, id).await;
    assert_eq!(value.0, ENCRYPTED_FORMAT);
    assert_eq!(
        keyring.decrypt(LegacyOAuth, id, &value.1).unwrap().expose(),
        HTTP_REPLACEMENT_SECRET
    );
    updated
}

/// Mirrors the existing OAuth integration helper: synthetic TOTP enrollment
/// and recent-MFA state bound to the signed human token JTI. It does not run
/// the end-user TOTP verification endpoint.
async fn record_test_only_recent_mfa(pool: &PgPool, username: &str, bearer: &str) {
    let user = crate::db::get_user_by_username(pool, username)
        .await
        .expect("OAuth storage human lookup succeeds")
        .expect("OAuth storage human exists");
    let totp = crate::db::get_totp_credential(pool, &user.id)
        .await
        .expect("OAuth storage TOTP lookup succeeds");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        crate::db::save_pending_totp_credential(pool, &user.id, "oauth-storage-test-seed")
            .await
            .expect("OAuth storage synthetic TOTP enrollment saves");
        assert!(crate::db::enable_totp_credential(pool, &user.id, 0)
            .await
            .expect("OAuth storage synthetic TOTP enrollment enables"));
    }
    sqlx::query(
        "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '10 minutes')
         ON CONFLICT (user_id, token_jti) DO UPDATE
         SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
    )
    .bind(&user.id)
    .bind(token_jti(bearer))
    .execute(pool)
    .await
    .expect("OAuth storage synthetic recent MFA records");
}

fn token_jti(bearer: &str) -> String {
    let token = bearer.strip_prefix("Bearer ").expect("Bearer token");
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload decodes");
    let claims: serde_json::Value = serde_json::from_slice(&payload).expect("JWT payload is JSON");
    claims["jti"]
        .as_str()
        .expect("signed human token contains jti")
        .to_owned()
}

async fn assert_http_readback(
    server: &TestServer,
    id: &str,
    machine_bearer: &str,
    updated: &serde_json::Value,
) {
    let response = server
        .get(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", machine_bearer)
        .await;
    response.assert_status_ok();
    let detail: serde_json::Value = response.json();
    assert_eq!(detail["data"], updated["data"]);
    let response = server
        .get("/api/oauth/providers")
        .add_header("Authorization", machine_bearer)
        .await;
    response.assert_status_ok();
    let list: serde_json::Value = response.json();
    assert!(list["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|value| value.as_object().unwrap().len() == 11));
    assert!(!list.to_string().contains("provider-secret:v1:"));
}
