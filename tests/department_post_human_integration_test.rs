use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "department-post-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "DepartmentPostBoundary#123";

struct BoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> BoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("department/post HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("department-post-boundary-{suffix}");
    let password = "DepartmentPostBoundary#123".to_owned();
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
    .expect("department/post boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("department/post boundary pool should initialize");
    BoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(fixture: &BoundaryFixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .add_header("User-Agent", "DepartmentPostBoundary/human")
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

async fn machine_token(fixture: &BoundaryFixture) -> String {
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

async fn enable_recent_mfa(fixture: &BoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("department/post boundary user lookup")
        .expect("department/post boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("department/post boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "department-post-boundary-seed")
            .await
            .expect("department/post boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("department/post boundary TOTP enablement"));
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
    .expect("department/post boundary recent MFA");
}

async fn create_organizations(fixture: &BoundaryFixture, suffix: &str) -> (String, String) {
    let first = db::create_organization(
        &fixture.pool,
        &format!("department-post-a-{suffix}"),
        "Department Post A",
        "customer",
    )
    .await
    .expect("first organization should be created");
    let second = db::create_organization(
        &fixture.pool,
        &format!("department-post-b-{suffix}"),
        "Department Post B",
        "customer",
    )
    .await
    .expect("second organization should be created");
    (first.id, second.id)
}

#[tokio::test]
async fn department_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (organization_id, other_organization_id) = create_organizations(&fixture, &suffix).await;
    let payload = json!({"code": "engineering", "name": "Engineering", "sort_order": 10});

    let machine_create = fixture
        .server
        .post(&format!(
            "/v1/admin/organizations/{organization_id}/departments"
        ))
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);
    let no_factor_create = fixture
        .server
        .post(&format!(
            "/v1/admin/organizations/{organization_id}/departments"
        ))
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
        .post(&format!(
            "/v1/admin/organizations/{organization_id}/departments"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let department_id = created.json::<Value>()["data"]["id"]
        .as_str()
        .expect("department id")
        .to_owned();
    let updated = fixture
        .server
        .put(&format!(
            "/v1/admin/organizations/{organization_id}/departments/{department_id}"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"name": "Platform Engineering"}))
        .await;
    updated.assert_status_ok();
    let deactivated = fixture
        .server
        .post(&format!(
            "/v1/admin/organizations/{organization_id}/departments/{department_id}/deactivate"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    deactivated.assert_status_ok();
    assert!(!deactivated.json::<Value>()["data"]["active"]
        .as_bool()
        .unwrap());

    let cross_organization = fixture
        .server
        .put(&format!(
            "/v1/admin/organizations/{other_organization_id}/departments/{department_id}"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"name": "Must not cross"}))
        .await;
    assert_eq!(cross_organization.status_code(), 404);
    assert_audit_events(&fixture, "department", &department_id).await;
}

#[tokio::test]
async fn post_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (organization_id, other_organization_id) = create_organizations(&fixture, &suffix).await;
    let payload = json!({"code": "engineer", "name": "Engineer", "sort_order": 10});

    let machine_create = fixture
        .server
        .post(&format!("/v1/admin/organizations/{organization_id}/posts"))
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);
    let no_factor_create = fixture
        .server
        .post(&format!("/v1/admin/organizations/{organization_id}/posts"))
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
        .post(&format!("/v1/admin/organizations/{organization_id}/posts"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let post_id = created.json::<Value>()["data"]["id"]
        .as_str()
        .expect("post id")
        .to_owned();
    let updated = fixture
        .server
        .put(&format!(
            "/v1/admin/organizations/{organization_id}/posts/{post_id}"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"name": "Platform Engineer"}))
        .await;
    updated.assert_status_ok();
    let deactivated = fixture
        .server
        .post(&format!(
            "/v1/admin/organizations/{organization_id}/posts/{post_id}/deactivate"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    deactivated.assert_status_ok();
    assert!(!deactivated.json::<Value>()["data"]["active"]
        .as_bool()
        .unwrap());

    let cross_organization = fixture
        .server
        .put(&format!(
            "/v1/admin/organizations/{other_organization_id}/posts/{post_id}"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"name": "Must not cross"}))
        .await;
    assert_eq!(cross_organization.status_code(), 404);
    assert_audit_events(&fixture, "post", &post_id).await;
}

async fn assert_audit_events(fixture: &BoundaryFixture, resource: &str, resource_id: &str) {
    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("department/post audit logs");
    for event in [
        format!("{resource}.created"),
        format!("{resource}.updated"),
        format!("{resource}.deactivated"),
    ] {
        assert!(logs.iter().any(|(event_type, audit_actor, detail, _)| {
            event_type == &event
                && audit_actor.as_deref() == Some(actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(resource_id))
        }));
    }
}
