use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "service-client-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "ServiceClientBoundary#123";

struct ServiceBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> ServiceBoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("service client HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("service-client-boundary-{suffix}");
    let password = "ServiceClientBoundary#123".to_owned();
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
        mfa_secret_key: Some(Uuid::new_v4().simple().to_string()),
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
    .expect("service client boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("service client boundary pool should initialize");
    ServiceBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(fixture: &ServiceBoundaryFixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .add_header("User-Agent", "ServiceClientBoundary/human")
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

async fn machine_token(fixture: &ServiceBoundaryFixture) -> String {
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

async fn enable_recent_mfa(fixture: &ServiceBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("service client boundary lookup")
        .expect("service client boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("service client boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "service-client-boundary-seed")
            .await
            .expect("service client boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("service client boundary TOTP enablement"));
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
    .expect("service client boundary recent MFA");
}

fn totp_code_at_step(seed: &str, step: u64) -> String {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .expect("server-issued TOTP seed should be valid base32");
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".to_owned()),
        "verification".to_owned(),
    )
    .expect("TOTP test input should use the server profile");
    totp.generate(step * 30)
}

#[tokio::test]
async fn service_client_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let service_id = format!("service-boundary-{suffix}");
    let secret = "ServiceBoundarySecret#123";
    let payload = json!({
        "service_id": service_id,
        "service_secret": secret,
        "name": "Service boundary",
        "allowed_scopes": ["read"],
        "allowed_audiences": ["admin-backend"]
    });

    let machine_create = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);

    let no_factor_create = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    assert_eq!(no_factor_create.status_code(), 403);
    assert_eq!(
        no_factor_create.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(&fixture, &human).await;
    let created = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let created_body: Value = created.json();
    assert_eq!(created_body["service_id"], service_id);
    assert!(!created_body.to_string().contains(secret));

    let machine_update = fixture
        .server
        .put(&format!("/v1/admin/services/{service_id}"))
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"name": "Machine must not update"}))
        .await;
    assert_eq!(machine_update.status_code(), 403);

    let updated = fixture
        .server
        .put(&format!("/v1/admin/services/{service_id}"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"name": "Service boundary updated", "active": false}))
        .await;
    updated.assert_status_ok();

    let invalid_scope = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "service_id": format!("invalid-{suffix}"),
            "service_secret": secret,
            "name": "Invalid service",
            "allowed_scopes": ["read write"],
            "allowed_audiences": ["admin-backend"]
        }))
        .await;
    assert_eq!(invalid_scope.status_code(), 400);

    let fetched = fixture
        .server
        .get(&format!("/v1/admin/services/{service_id}"))
        .add_header("Authorization", format!("Bearer {machine}"))
        .await;
    fetched.assert_status_ok();
    let fetched_body: Value = fetched.json();
    assert_eq!(fetched_body["name"], "Service boundary updated");
    assert!(!fetched_body.to_string().contains(secret));

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("service client audit logs");
    for event in ["service.registered", "service.updated"] {
        assert!(logs.iter().any(|(event_type, audit_actor, _, _)| {
            event_type == event && audit_actor.as_deref() == Some(actor.as_str())
        }));
    }
}

#[tokio::test]
async fn human_admin_can_enroll_and_verify_own_totp_without_changing_machine_authority() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;

    let machine_enrollment = fixture
        .server
        .post("/v1/user/mfa/totp/enroll")
        .add_header("Authorization", format!("Bearer {machine}"))
        .await;
    assert_eq!(machine_enrollment.status_code(), 403);
    assert_eq!(machine_enrollment.json::<Value>()["code"], 1014);

    let suffix = Uuid::new_v4().simple().to_string();
    let service_id = format!("admin-mfa-{suffix}");
    let service_payload = json!({
        "service_id": service_id,
        "service_secret": format!("AdminMfaSecret#{suffix}"),
        "name": "Admin MFA acceptance",
        "allowed_scopes": ["read"],
        "allowed_audiences": ["admin-backend"]
    });

    let missing_enrollment = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&service_payload)
        .await;
    assert_eq!(missing_enrollment.status_code(), 403);
    assert_eq!(
        missing_enrollment.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    let enrollment = fixture
        .server
        .post("/v1/user/mfa/totp/enroll")
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    enrollment.assert_status_ok();
    let seed = enrollment.json::<Value>()["data"]["manual_entry_key"]
        .as_str()
        .expect("TOTP enrollment should return its one-time seed")
        .to_owned();
    let enrollment_step = chrono::Utc::now().timestamp() as u64 / 30;
    let enrollment_verify = fixture
        .server
        .post("/v1/user/mfa/totp/verify")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({ "code": totp_code_at_step(&seed, enrollment_step) }))
        .await;
    enrollment_verify.assert_status_ok();
    assert_eq!(enrollment_verify.json::<Value>()["data"]["enabled"], true);

    let missing_recent_proof = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&service_payload)
        .await;
    assert_eq!(missing_recent_proof.status_code(), 403);
    assert_eq!(
        missing_recent_proof.json::<Value>()["error"],
        "mfa_required"
    );

    let machine_write = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&service_payload)
        .await;
    assert_eq!(machine_write.status_code(), 403);

    let current_step = chrono::Utc::now().timestamp() as u64 / 30;
    let proof_step = current_step.max(enrollment_step + 1);
    let recent_verification = fixture
        .server
        .post("/v1/user/mfa/verify")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({ "totp_code": totp_code_at_step(&seed, proof_step) }))
        .await;
    recent_verification.assert_status_ok();

    let created = fixture
        .server
        .post("/v1/admin/services")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&service_payload)
        .await;
    created.assert_status_ok();
    assert_eq!(created.json::<Value>()["service_id"], service_id);
    sqlx::query("DELETE FROM service_clients WHERE service_id = $1")
        .bind(service_id)
        .execute(&fixture.pool)
        .await
        .expect("the isolated service row should be removed after acceptance");
}
