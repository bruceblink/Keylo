use axum_test::TestServer;
#[path = "support/native_totp_login.rs"]
mod native_totp;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "auth-admin-boundary-machine";
const ADMIN_CLIENT_SECRET: &str = "AuthAdminBoundaryMachine#123";

struct AuthAdminBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> AuthAdminBoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("auth admin HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("auth-admin-boundary-{suffix}");
    let password = "AuthAdminBoundaryHuman#123".to_owned();
    let config = Config {
        environment: "test".to_owned(),
        database_url: database_url.clone(),
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.clone()),
        mfa_require_for_admins: true,
        mfa_secret_key: Some(native_totp::key()),
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await
    .expect("auth admin boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("auth admin boundary pool should initialize");
    AuthAdminBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(fixture: &AuthAdminBoundaryFixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .add_header("User-Agent", "AuthAdminBoundary/human")
        .json(&json!({
            "client_id": fixture.username,
            "client_secret": fixture.password
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("human token should be returned")
        .to_owned()
}

async fn machine_token(fixture: &AuthAdminBoundaryFixture) -> String {
    let response = fixture
        .server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("machine token should be returned")
        .to_owned()
}

#[tokio::test]
async fn auth_admin_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let client_id = format!("auth-boundary-client-{suffix}");
    let client_secret = "AuthBoundaryClient#123";

    let machine_create = fixture
        .server
        .post("/v1/admin/clients")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "name": "Auth boundary client"
        }))
        .await;
    assert_eq!(machine_create.status_code(), 403);

    let no_factor_create = fixture
        .server
        .post("/v1/admin/clients")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "name": "Auth boundary client"
        }))
        .await;
    assert_eq!(no_factor_create.status_code(), 403);
    assert_eq!(
        no_factor_create.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    let (human, _) = native_totp::enroll_and_login(
        &fixture.server,
        &human,
        &fixture.username,
        &fixture.password,
    )
    .await;
    let created = fixture
        .server
        .post("/v1/admin/clients")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "name": "Auth boundary client"
        }))
        .await;
    created.assert_status_ok();
    let created_body: Value = created.json();
    assert_eq!(created_body["client_id"], client_id);
    assert!(!created_body.to_string().contains(client_secret));

    let updated = fixture
        .server
        .put(&format!("/v1/admin/clients/{client_id}"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "client_secret": "AuthBoundaryClientUpdated#123",
            "name": "Auth boundary client updated",
            "active": false
        }))
        .await;
    updated.assert_status_ok();
    assert!(!updated.text().contains("AuthBoundaryClientUpdated#123"));

    let machine_blacklist = fixture
        .server
        .post("/v1/admin/blacklist")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"token": "auth-boundary-token", "reason": "test"}))
        .await;
    assert_eq!(machine_blacklist.status_code(), 403);
    let blacklisted = fixture
        .server
        .post("/v1/admin/blacklist")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "token": "auth-boundary-token",
            "reason": "test",
            "expires_at": 4102444800_i64
        }))
        .await;
    blacklisted.assert_status_ok();
    assert!(!blacklisted.text().contains("auth-boundary-token"));
    assert!(
        db::is_token_blacklisted(&fixture.pool, "auth-boundary-token")
            .await
            .expect("blacklist state should be queryable")
    );

    let machine_cleanup = fixture
        .server
        .post("/v1/admin/audit-logs/cleanup")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"retention_days": 365}))
        .await;
    assert_eq!(machine_cleanup.status_code(), 403);
    let cleanup = fixture
        .server
        .post("/v1/admin/audit-logs/cleanup")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"retention_days": 365}))
        .await;
    cleanup.assert_status_ok();

    assert_admin_audit_actors(&fixture).await;
}

async fn assert_admin_audit_actors(fixture: &AuthAdminBoundaryFixture) {
    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("auth admin audit logs");
    for event in [
        "admin.client.created",
        "admin.client.updated",
        "admin.token.blacklisted",
        "admin.audit_logs.cleaned",
    ] {
        assert!(logs.iter().any(|(event_type, audit_actor, _, _)| {
            event_type == event && audit_actor.as_deref() == Some(actor.as_str())
        }));
    }
}
