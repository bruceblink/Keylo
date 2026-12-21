use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "principal-human-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "PrincipalHumanBoundary#123";

struct PrincipalBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> PrincipalBoundaryFixture {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("principal HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("principal-boundary-{suffix}");
    let password = "PrincipalBoundary#123".to_owned();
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
    .expect("principal boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("principal boundary pool should initialize");
    PrincipalBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn human_token(
    server: &TestServer,
    username: &str,
    password: &str,
    user_agent: &str,
) -> String {
    let response = server
        .post("/v1/auth/token")
        .add_header("User-Agent", user_agent)
        .json(&json!({"client_id": username, "client_secret": password}))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("human token should be returned")
        .to_owned()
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

fn token_jti(token: &str) -> String {
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload must be base64url");
    let payload: Value = serde_json::from_slice(&payload).expect("JWT payload must be JSON");
    payload["jti"].as_str().expect("JWT jti claim").to_owned()
}

async fn enable_recent_mfa(fixture: &PrincipalBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("principal boundary user lookup")
        .expect("principal boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("principal boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "principal-boundary-seed")
            .await
            .expect("principal boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("principal boundary TOTP enablement"));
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
    .expect("principal boundary recent MFA");
}

async fn principal_id(server: &TestServer, token: &str) -> String {
    let response = server
        .get("/v1/auth/me")
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["principal_id"]
        .as_str()
        .expect("principal id should be returned")
        .to_owned()
}

#[tokio::test]
async fn principal_role_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture.server).await;
    let human = human_token(
        &fixture.server,
        &fixture.username,
        &fixture.password,
        "PrincipalBoundary/role-human",
    )
    .await;
    let principal_id = principal_id(&fixture.server, &human).await;
    let role = db::create_role(
        &fixture.pool,
        &format!("principal-boundary-role-{}", Uuid::new_v4().simple()),
        Some("Principal human boundary role"),
    )
    .await
    .expect("principal boundary role should be created");
    let payload = json!({"role_id": role.id});

    let machine_assign = fixture
        .server
        .post(&format!("/v1/admin/principals/{principal_id}/roles"))
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_assign.status_code(), 403);

    let no_factor = fixture
        .server
        .post(&format!("/v1/admin/principals/{principal_id}/roles"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    assert_eq!(no_factor.status_code(), 403);
    assert_eq!(
        no_factor.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(&fixture, &human).await;
    let assigned = fixture
        .server
        .post(&format!("/v1/admin/principals/{principal_id}/roles"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    assigned.assert_status_ok();

    let revoked = fixture
        .server
        .delete(&format!(
            "/v1/admin/principals/{principal_id}/roles/{}",
            role.id
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    revoked.assert_status_ok();

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("principal role audit logs");
    for event_type in ["principal.role_assigned", "principal.role_revoked"] {
        assert!(
            logs.iter().any(|(event, audit_actor, detail, _)| {
                event == event_type
                    && audit_actor.as_deref() == Some(actor.as_str())
                    && detail
                        .as_deref()
                        .is_some_and(|value| value.contains(&principal_id))
            }),
            "missing principal role audit actor for {event_type}"
        );
    }
}

#[tokio::test]
async fn principal_session_mutations_require_human_recent_factor_and_cleanup() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture.server).await;
    let human = human_token(
        &fixture.server,
        &fixture.username,
        &fixture.password,
        "PrincipalBoundary/session-human",
    )
    .await;
    let principal_id = principal_id(&fixture.server, &human).await;
    let no_factor = human_token(
        &fixture.server,
        &fixture.username,
        &fixture.password,
        "PrincipalBoundary/session-no-factor",
    )
    .await;

    let sessions = fixture
        .server
        .get(&format!(
            "/v1/admin/principals/{principal_id}/refresh-sessions"
        ))
        .add_header("Authorization", format!("Bearer {no_factor}"))
        .await;
    sessions.assert_status_ok();
    let session_id = sessions.json::<Value>()["data"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|item| item["user_agent"] == "PrincipalBoundary/session-no-factor")
        })
        .expect("no-factor refresh session should be listed")["id"]
        .as_str()
        .expect("session id should be listed")
        .to_owned();

    let machine_revoke = fixture
        .server
        .delete(&format!("/v1/admin/refresh-sessions/{session_id}"))
        .add_header("Authorization", format!("Bearer {machine}"))
        .await;
    assert_eq!(machine_revoke.status_code(), 403);
    let no_factor_revoke = fixture
        .server
        .delete(&format!("/v1/admin/refresh-sessions/{session_id}"))
        .add_header("Authorization", format!("Bearer {no_factor}"))
        .await;
    assert_eq!(no_factor_revoke.status_code(), 403);
    assert_eq!(
        no_factor_revoke.json::<Value>()["error"],
        "mfa_enrollment_required"
    );

    enable_recent_mfa(&fixture, &no_factor).await;
    let revoked = fixture
        .server
        .delete(&format!("/v1/admin/refresh-sessions/{session_id}"))
        .add_header("Authorization", format!("Bearer {no_factor}"))
        .await;
    revoked.assert_status_ok();

    let machine_cleanup = fixture
        .server
        .post("/v1/admin/authorization-audit-logs/cleanup")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"retention_days": 3650}))
        .await;
    assert_eq!(machine_cleanup.status_code(), 403);
    let cleanup = fixture
        .server
        .post("/v1/admin/authorization-audit-logs/cleanup")
        .add_header("Authorization", format!("Bearer {no_factor}"))
        .json(&json!({"retention_days": 3650}))
        .await;
    cleanup.assert_status_ok();
    assert_eq!(cleanup.json::<Value>()["retention_days"], 3650);
}
