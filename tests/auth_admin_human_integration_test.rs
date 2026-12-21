use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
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
        redis_url: None,
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.clone()),
        mfa_require_for_admins: true,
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

fn token_jti(token: &str) -> String {
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload must be base64url");
    let payload: Value = serde_json::from_slice(&payload).expect("JWT payload must be JSON");
    payload["jti"].as_str().expect("JWT jti claim").to_owned()
}

async fn enable_recent_mfa(fixture: &AuthAdminBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("auth admin boundary user lookup")
        .expect("auth admin boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("auth admin boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "auth-admin-boundary-seed")
            .await
            .expect("auth admin boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("auth admin boundary TOTP enablement"));
    }
    sqlx::query(
        "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '10 minutes')
         ON CONFLICT (user_id, token_jti) DO UPDATE
         SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
    )
    .bind(&user.id)
    .bind(token_jti(token))
    .execute(&fixture.pool)
    .await
    .expect("auth admin boundary recent MFA");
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

    enable_recent_mfa(&fixture, &human).await;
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
