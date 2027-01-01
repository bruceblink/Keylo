use super::*;
use axum_test::TestServer;
use std::sync::Arc;

#[path = "../../tests/support/native_totp_login.rs"]
mod native_totp;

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
        &fixture.human_password,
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
        mfa_secret_key: Some(native_totp::key()),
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
    response.json::<serde_json::Value>()["access_token"]
        .as_str()
        .expect("named human login returns an access token")
        .to_owned()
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
    human_password: &str,
    human_token: &str,
    id: &str,
) -> serde_json::Value {
    let without_factor = server
        .put(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", format!("Bearer {human_token}"))
        .json(&serde_json::json!({"client_secret":HTTP_REPLACEMENT_SECRET}))
        .await;
    assert_eq!(without_factor.status_code(), 403);
    assert_eq!(
        without_factor.json::<serde_json::Value>()["error"],
        "mfa_enrollment_required"
    );
    let (current_token, _) =
        native_totp::enroll_and_login(server, human_token, username, human_password).await;
    let stale = server
        .put(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", format!("Bearer {human_token}"))
        .json(&serde_json::json!({"client_secret":HTTP_REPLACEMENT_SECRET}))
        .await;
    assert_eq!(stale.status_code(), 401);
    let response = server
        .put(&format!("/api/oauth/providers/{id}"))
        .add_header("Authorization", format!("Bearer {current_token}"))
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
