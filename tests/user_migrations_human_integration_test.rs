use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "user-migrations-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "UserMigrationsBoundary#123";

struct MigrationBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> MigrationBoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("user migration HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("user-migrations-boundary-{suffix}");
    let password = "UserMigrationsBoundary#123".to_owned();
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
    .expect("user migration boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("user migration boundary pool should initialize");
    MigrationBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(fixture: &MigrationBoundaryFixture, user_agent: &str) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .add_header("User-Agent", user_agent)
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

async fn machine_token(fixture: &MigrationBoundaryFixture) -> String {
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

async fn enable_recent_mfa(fixture: &MigrationBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("user migration boundary lookup")
        .expect("user migration boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("user migration boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "user-migrations-boundary-seed")
            .await
            .expect("user migration boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("user migration boundary TOTP enablement"));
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
    .expect("user migration boundary recent MFA");
}

fn import_payload(prefix: &str, dry_run: bool) -> Value {
    json!({
        "provider": "agileboot",
        "dry_run": dry_run,
        "users": [{
            "external_user_id": format!("{prefix}-external"),
            "username": format!("{prefix}-user"),
            "email": format!("{prefix}-user@example.test"),
            "password": "MigrationBoundary#123",
            "active": true
        }]
    })
}

#[tokio::test]
async fn user_migrations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture, "UserMigrationsBoundary/human").await;
    let prefix = format!("migration-boundary-{}", Uuid::new_v4().simple());
    let payload = import_payload(&prefix, false);

    let machine_import = fixture
        .server
        .post("/v1/admin/users/migrations/import")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_import.status_code(), 403);

    let no_factor_import = fixture
        .server
        .post("/v1/admin/users/migrations/import")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    assert_eq!(no_factor_import.status_code(), 403);
    assert_eq!(
        no_factor_import.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(&fixture, &human).await;
    let imported = fixture
        .server
        .post("/v1/admin/users/migrations/import")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    imported.assert_status_ok();
    assert_eq!(imported.json::<Value>()["summary"]["failed"], 0);

    let updated_username = format!("{prefix}-updated-user");
    let updated_payload = json!({
        "provider": "agileboot",
        "dry_run": false,
        "users": [{
            "external_user_id": format!("{prefix}-external"),
            "username": updated_username,
            "email": format!("{prefix}-updated@example.test"),
            "password": "MigrationBoundaryUpdated#123",
            "active": true
        }]
    });
    let updated = fixture
        .server
        .post("/v1/admin/users/migrations/import")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&updated_payload)
        .await;
    updated.assert_status_ok();
    assert_eq!(updated.json::<Value>()["summary"]["failed"], 0);
    let updated_login = fixture
        .server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": format!("{prefix}-updated-user"),
            "client_secret": "MigrationBoundaryUpdated#123"
        }))
        .await;
    updated_login.assert_status_ok();

    let job = fixture
        .server
        .post("/v1/admin/users/migrations/jobs")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&import_payload(&format!("{prefix}-machine"), true))
        .await;
    assert_eq!(job.status_code(), 403);
    let job = fixture
        .server
        .post("/v1/admin/users/migrations/jobs")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&import_payload(&format!("{prefix}-job"), true))
        .await;
    job.assert_status_ok();
    let job_id = job.json::<Value>()["job_id"]
        .as_str()
        .expect("job id should be returned")
        .to_owned();
    let mut status = String::new();
    for _ in 0..80 {
        let response = fixture
            .server
            .get(&format!("/v1/admin/users/migrations/jobs/{job_id}"))
            .add_header("Authorization", format!("Bearer {human}"))
            .await;
        response.assert_status_ok();
        status = response.json::<Value>()["job"]["status"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if status == "completed" || status == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(status, "completed");

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("user migration audit logs");
    assert!(logs.iter().any(|(event, audit_actor, _, _)| {
        event == "migration.third_party.users.import"
            && audit_actor.as_deref() == Some(actor.as_str())
    }));
}
