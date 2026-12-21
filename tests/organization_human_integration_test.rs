use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "organization-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "OrganizationBoundary#123";

struct OrganizationBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> OrganizationBoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("organization HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("organization-boundary-{suffix}");
    let password = "OrganizationBoundary#123".to_owned();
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
    .expect("organization boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("organization boundary pool should initialize");
    OrganizationBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(fixture: &OrganizationBoundaryFixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .add_header("User-Agent", "OrganizationBoundary/human")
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

async fn machine_token(fixture: &OrganizationBoundaryFixture) -> String {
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

async fn enable_recent_mfa(fixture: &OrganizationBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("organization boundary lookup")
        .expect("organization boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("organization boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "organization-boundary-seed")
            .await
            .expect("organization boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("organization boundary TOTP enablement"));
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
    .expect("organization boundary recent MFA");
}

#[tokio::test]
async fn organization_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let customer_payload = json!({
        "slug": format!("organization-boundary-{suffix}"),
        "name": "Organization boundary customer",
        "kind": "customer"
    });

    let machine_create = fixture
        .server
        .post("/v1/admin/organizations")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&customer_payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);

    let no_factor_create = fixture
        .server
        .post("/v1/admin/organizations")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&customer_payload)
        .await;
    assert_eq!(no_factor_create.status_code(), 403);
    assert_eq!(
        no_factor_create.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(&fixture, &human).await;
    let created = fixture
        .server
        .post("/v1/admin/organizations")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&customer_payload)
        .await;
    created.assert_status_ok();
    let organization_id = created.json::<Value>()["data"]["id"]
        .as_str()
        .expect("organization id")
        .to_owned();

    let status_path = format!("/v1/admin/organizations/{organization_id}/status");
    let machine_status = fixture
        .server
        .put(&status_path)
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"status": "disabled"}))
        .await;
    assert_eq!(machine_status.status_code(), 403);
    let disabled = fixture
        .server
        .put(&status_path)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"status": "disabled"}))
        .await;
    disabled.assert_status_ok();
    let active = fixture
        .server
        .put(&status_path)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"status": "active"}))
        .await;
    active.assert_status_ok();

    let target = db::create_user(
        &fixture.pool,
        &format!("organization-target-{suffix}"),
        &format!("organization-target-{suffix}@example.test"),
        Some("OrganizationTarget#123"),
    )
    .await
    .expect("organization target user should be created");
    let principal = db::get_principal_by_ref(&fixture.pool, "user", &target.id)
        .await
        .expect("organization target principal lookup")
        .expect("organization target principal exists");
    let membership_path = format!(
        "/v1/admin/organizations/{organization_id}/memberships/{}",
        principal.id
    );
    let machine_membership = fixture
        .server
        .put(&membership_path)
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"status": "active", "management_role": "owner"}))
        .await;
    assert_eq!(machine_membership.status_code(), 403);
    let membership = fixture
        .server
        .put(&membership_path)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"status": "active", "management_role": "owner"}))
        .await;
    membership.assert_status_ok();

    let internal_payload = json!({
        "slug": format!("organization-boundary-internal-{suffix}"),
        "name": "Organization boundary internal",
        "kind": "internal"
    });
    let internal = fixture
        .server
        .post("/v1/admin/organizations")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&internal_payload)
        .await;
    internal.assert_status_ok();
    let internal_id = internal.json::<Value>()["data"]["id"]
        .as_str()
        .expect("internal organization id")
        .to_owned();
    let cross_kind_membership = fixture
        .server
        .put(&format!(
            "/v1/admin/organizations/{internal_id}/memberships/{}",
            principal.id
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"status": "pending"}))
        .await;
    assert_eq!(cross_kind_membership.status_code(), 400);

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("organization audit logs");
    for (event, expected_detail) in [
        ("organization.created", organization_id.clone()),
        ("organization.status_changed", organization_id.clone()),
        ("organization.membership_changed", organization_id.clone()),
    ] {
        assert!(logs.iter().any(|(event_type, audit_actor, detail, _)| {
            event_type == event
                && audit_actor.as_deref() == Some(actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(&expected_detail))
        }));
    }
}
