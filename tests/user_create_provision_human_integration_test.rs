#[path = "support/native_totp_login.rs"]
mod native_totp;

use axum_test::TestServer;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "user-create-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "UserCreateBoundary#123";

struct UserCreateBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> UserCreateBoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("user create HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("user-create-boundary-{suffix}");
    let password = "UserCreateBoundary#123".to_owned();
    let config = Config {
        environment: "test".to_owned(),
        database_url: database_url.clone(),
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.clone()),
        mfa_require_for_admins: true,
        mfa_secret_key: Some(native_totp::key()),
        security_state_namespace: format!("test-{username}"),
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await
    .expect("user create boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("user create boundary pool should initialize");
    UserCreateBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(fixture: &UserCreateBoundaryFixture, user_agent: &str) -> String {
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

async fn machine_token(fixture: &UserCreateBoundaryFixture) -> String {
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

async fn enable_recent_mfa(fixture: &UserCreateBoundaryFixture, token: &str) -> (String, String) {
    native_totp::enroll_and_login(&fixture.server, token, &fixture.username, &fixture.password)
        .await
}

#[tokio::test]
async fn user_create_and_provision_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture, "UserCreateBoundary/human").await;
    let create_payload = json!({
        "username": format!("created-user-{}", Uuid::new_v4().simple()),
        "email": format!("created-user-{}@example.test", Uuid::new_v4().simple()),
        "password": "CreatedUser#123"
    });

    let machine_create = fixture
        .server
        .post("/v1/admin/users")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&create_payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);

    let no_factor = fixture
        .server
        .post("/v1/admin/users")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&create_payload)
        .await;
    assert_eq!(no_factor.status_code(), 403);
    assert_eq!(
        no_factor.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    let (human, _) = enable_recent_mfa(&fixture, &human).await;
    let created = fixture
        .server
        .post("/v1/admin/users")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&create_payload)
        .await;
    created.assert_status_ok();
    let created_user_id = created.json::<Value>()["data"]["id"]
        .as_str()
        .expect("created user id")
        .to_owned();

    let provision_payload = json!({
        "username": format!("provisioned-user-{}", Uuid::new_v4().simple()),
        "email": format!("provisioned-user-{}@example.test", Uuid::new_v4().simple()),
        "password": "ProvisionedUser#123",
        "user_class": "internal_employee"
    });
    let machine_provision = fixture
        .server
        .post("/v1/admin/users/provision")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&provision_payload)
        .await;
    assert_eq!(machine_provision.status_code(), 403);
    let provisioned = fixture
        .server
        .post("/v1/admin/users/provision")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&provision_payload)
        .await;
    provisioned.assert_status_ok();
    let provisioned_user_id = provisioned.json::<Value>()["data"]["user"]["id"]
        .as_str()
        .expect("provisioned user id")
        .to_owned();

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("user create audit logs");
    for (event_type, user_id) in [
        ("user.created", created_user_id),
        ("user.provisioned", provisioned_user_id),
    ] {
        assert!(
            logs.iter().any(|(event, audit_actor, detail, _)| {
                event == event_type
                    && audit_actor.as_deref() == Some(actor.as_str())
                    && detail
                        .as_deref()
                        .is_some_and(|value| value.contains(&user_id))
            }),
            "missing user audit actor for {event_type}"
        );
    }
}
