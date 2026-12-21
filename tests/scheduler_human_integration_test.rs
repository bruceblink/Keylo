use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "scheduler-human-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "SchedulerHumanBoundary#123";

struct SchedulerBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> SchedulerBoundaryFixture {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("scheduler HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("scheduler-boundary-{suffix}");
    let password = "SchedulerBoundary#123".to_owned();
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
    .expect("scheduler boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("scheduler boundary pool should initialize");
    SchedulerBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn machine_token(server: &TestServer) -> String {
    let response = server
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

async fn human_token(server: &TestServer, username: &str, password: &str) -> String {
    let response = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": username,
            "client_secret": password
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("human token should be returned")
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

async fn enable_recent_mfa(fixture: &SchedulerBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("scheduler boundary user lookup")
        .expect("scheduler boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("scheduler boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "scheduler-boundary-seed")
            .await
            .expect("scheduler boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("scheduler boundary TOTP enablement"));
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
    .expect("scheduler boundary recent MFA");
}

fn enqueue_payload(key: &str) -> Value {
    json!({
        "task_type": "third-party-user-import",
        "input": {"provider": "scheduler-boundary", "users": []},
        "idempotency_key": key
    })
}

#[tokio::test]
async fn scheduler_enqueue_requires_human_recent_factor_and_is_idempotent() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture.server).await;
    let human = human_token(&fixture.server, &fixture.username, &fixture.password).await;
    let key = format!("scheduler-boundary-{}", Uuid::new_v4().simple());
    let payload = enqueue_payload(&key);

    let machine_response = fixture
        .server
        .post("/v1/admin/scheduler/tasks")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_response.status_code(), 403);

    let no_factor = fixture
        .server
        .post("/v1/admin/scheduler/tasks")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    assert_eq!(no_factor.status_code(), 403);
    assert_eq!(
        no_factor.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(&fixture, &human).await;
    let created = fixture
        .server
        .post("/v1/admin/scheduler/tasks")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let created_body = created.json::<Value>();
    let task_id = created_body["data"]["task"]["id"]
        .as_str()
        .expect("scheduler task id")
        .to_owned();
    assert_eq!(created_body["data"]["task"]["status"], "queued");
    assert_eq!(created_body["data"]["idempotent"], false);

    let duplicate = fixture
        .server
        .post("/v1/admin/scheduler/tasks")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    duplicate.assert_status_ok();
    let duplicate_body = duplicate.json::<Value>();
    assert_eq!(duplicate_body["data"]["task"]["id"], task_id);
    assert_eq!(duplicate_body["data"]["idempotent"], true);
    assert!(!duplicate_body.to_string().contains("\"input\""));
}

#[tokio::test]
async fn scheduler_cancel_requires_human_recent_factor_and_audits_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture.server).await;
    let human = human_token(&fixture.server, &fixture.username, &fixture.password).await;
    enable_recent_mfa(&fixture, &human).await;
    let key = format!("scheduler-cancel-boundary-{}", Uuid::new_v4().simple());
    let created = fixture
        .server
        .post("/v1/admin/scheduler/tasks")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&enqueue_payload(&key))
        .await;
    created.assert_status_ok();
    let task_id = created.json::<Value>()["data"]["task"]["id"]
        .as_str()
        .expect("scheduler task id")
        .to_owned();

    let machine_cancel = fixture
        .server
        .post(&format!("/v1/admin/scheduler/tasks/{task_id}/cancel"))
        .add_header("Authorization", format!("Bearer {machine}"))
        .await;
    assert_eq!(machine_cancel.status_code(), 403);

    let no_factor = human_token(&fixture.server, &fixture.username, &fixture.password).await;
    let no_factor_cancel = fixture
        .server
        .post(&format!("/v1/admin/scheduler/tasks/{task_id}/cancel"))
        .add_header("Authorization", format!("Bearer {no_factor}"))
        .await;
    assert_eq!(no_factor_cancel.status_code(), 403);
    assert_eq!(no_factor_cancel.json::<Value>()["error"], "mfa_required");

    enable_recent_mfa(&fixture, &no_factor).await;
    let cancelled = fixture
        .server
        .post(&format!("/v1/admin/scheduler/tasks/{task_id}/cancel"))
        .add_header("Authorization", format!("Bearer {no_factor}"))
        .await;
    cancelled.assert_status_ok();
    assert_eq!(cancelled.json::<Value>()["data"]["status"], "cancelled");

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("scheduler audit logs");
    assert!(logs.iter().any(|(event, audit_actor, _, _)| {
        event == "scheduler.task.enqueued" && audit_actor.as_deref() == Some(actor.as_str())
    }));
    assert!(logs.iter().any(|(event, audit_actor, _, _)| {
        event == "scheduler.task.cancelled" && audit_actor.as_deref() == Some(actor.as_str())
    }));
}
