use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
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

fn token_jti(token: &str) -> String {
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload must be base64url");
    let payload: Value = serde_json::from_slice(&payload).expect("JWT payload must be JSON");
    payload["jti"].as_str().expect("JWT jti claim").to_owned()
}

async fn enable_recent_mfa(fixture: &UserCreateBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("user create boundary lookup")
        .expect("user create boundary administrator exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("user create boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "user-create-boundary-seed")
            .await
            .expect("user create boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("user create boundary TOTP enablement"));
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
    .expect("user create boundary recent MFA");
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

    enable_recent_mfa(&fixture, &human).await;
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
