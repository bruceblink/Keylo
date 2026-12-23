#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{Context, Result};
use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures_util::FutureExt;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::panic::AssertUnwindSafe;
use test_database::{drop_database, fresh_database};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "user-mutation-human-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "UserMutationHumanBoundary#123";

struct UserMutationFixture {
    server: TestServer,
    pool: PgPool,
    maintenance_url: String,
    database_name: String,
    username: String,
    password: String,
}

async fn setup_fixture() -> Result<UserMutationFixture> {
    let (maintenance_url, database_name, database_url, pool) =
        fresh_database("keylo_user_mutation").await?;
    let username = format!("user-mutation-admin-{}", Uuid::new_v4().simple());
    let password = "UserMutationAdmin#123".to_owned();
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
    let setup = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await
    .context("user mutation router should initialize")
    .map(TestServer::new);
    match setup {
        Ok(server) => Ok(UserMutationFixture {
            server,
            pool,
            maintenance_url,
            database_name,
            username,
            password,
        }),
        Err(error) => {
            pool.close().await;
            match drop_database(&maintenance_url, "keylo_user_mutation", &database_name).await {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "isolated user mutation database cleanup also failed: {cleanup_error:#}"
                ))),
            }
        }
    }
}

async fn human_token(fixture: &UserMutationFixture, user_agent: &str) -> String {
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

async fn machine_token(fixture: &UserMutationFixture) -> String {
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

async fn enable_recent_mfa(fixture: &UserMutationFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("user mutation admin lookup")
        .expect("user mutation admin exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("user mutation TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "user-mutation-boundary-seed")
            .await
            .expect("user mutation TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("user mutation TOTP enablement"));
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
    .expect("user mutation recent MFA");
}

#[tokio::test]
async fn user_update_delete_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture()
        .await
        .expect("isolated user mutation fixture should initialize");
    let result = AssertUnwindSafe(verify_user_mutations(&fixture))
        .catch_unwind()
        .await;
    let maintenance_url = fixture.maintenance_url.clone();
    let database_name = fixture.database_name.clone();
    drop(fixture.server);
    fixture.pool.close().await;
    let cleanup = drop_database(&maintenance_url, "keylo_user_mutation", &database_name).await;
    match result {
        Ok(()) => cleanup.expect("isolated user mutation database should be removed"),
        Err(payload) => {
            cleanup.expect("isolated user mutation database should be removed after a panic");
            std::panic::resume_unwind(payload)
        }
    }
}

async fn verify_user_mutations(fixture: &UserMutationFixture) {
    let machine = machine_token(fixture).await;
    let human = human_token(fixture, "UserMutationBoundary/initial").await;
    let target = db::create_user(
        &fixture.pool,
        &format!("user-mutation-target-{}", Uuid::new_v4().simple()),
        &format!(
            "user-mutation-target-{}@example.test",
            Uuid::new_v4().simple()
        ),
        Some("TargetUser#123"),
    )
    .await
    .expect("target user should be created");

    let update_path = format!("/v1/admin/users/{}", target.id);
    let machine_update = fixture
        .server
        .put(&update_path)
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"email": "updated-target@example.test", "active": false}))
        .await;
    assert_eq!(machine_update.status_code(), 403);
    let no_factor_update = fixture
        .server
        .put(&update_path)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"email": "updated-target@example.test", "active": false}))
        .await;
    assert_eq!(no_factor_update.status_code(), 403);
    assert_eq!(
        no_factor_update.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(fixture, &human).await;
    let updated = fixture
        .server
        .put(&update_path)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"email": "updated-target@example.test", "active": false}))
        .await;
    updated.assert_status_ok();
    assert_eq!(updated.json::<Value>()["data"]["active"], false);

    let machine_delete = fixture
        .server
        .delete(&update_path)
        .add_header("Authorization", format!("Bearer {machine}"))
        .await;
    assert_eq!(machine_delete.status_code(), 403);
    let deleted = fixture
        .server
        .delete(&update_path)
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    deleted.assert_status_ok();
    assert_eq!(
        deleted.json::<Value>()["message"],
        "User deleted successfully"
    );
    assert!(db::get_user_by_id(&fixture.pool, &target.id)
        .await
        .expect("deleted user lookup")
        .is_none());

    let admin = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("platform admin lookup")
        .expect("platform admin exists");
    let guard = fixture
        .server
        .delete(&format!("/v1/admin/users/{}", admin.id))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    assert_eq!(guard.status_code(), 409);
    assert_eq!(guard.json::<Value>()["error"], "last_platform_admin");

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("user mutation audit logs");
    for event_type in ["user.disabled", "user.deleted"] {
        assert!(
            logs.iter().any(|(event, audit_actor, detail, _)| {
                event == event_type
                    && audit_actor.as_deref() == Some(actor.as_str())
                    && detail
                        .as_deref()
                        .is_some_and(|value| value.contains(&target.id))
            }),
            "missing user mutation audit actor for {event_type}"
        );
    }
}
