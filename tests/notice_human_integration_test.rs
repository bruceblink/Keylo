use axum_test::TestServer;
use base64::Engine as _;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "notice-human-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "NoticeHumanBoundary#123";

struct NoticeBoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> NoticeBoundaryFixture {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("notice HTTP tests require TEST_DATABASE_URL");
    let username = format!("notice-boundary-{}", Uuid::new_v4().simple());
    let password = "NoticeBoundary#123".to_owned();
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
    .expect("notice boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("notice boundary pool should initialize");
    NoticeBoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn access_token(server: &TestServer, username: &str, password: &str) -> String {
    let response = server
        .post("/v1/auth/token")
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
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload must be base64url");
    let payload: Value = serde_json::from_slice(&payload).expect("JWT payload must be JSON");
    payload["jti"].as_str().expect("JWT jti claim").to_owned()
}

async fn enable_recent_mfa(fixture: &NoticeBoundaryFixture, token: &str) {
    let user = db::get_user_by_username(&fixture.pool, &fixture.username)
        .await
        .expect("notice boundary user lookup")
        .expect("notice boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("notice boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(&fixture.pool, &user.id, "notice-boundary-seed")
            .await
            .expect("notice boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("notice boundary TOTP enablement"));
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
    .expect("notice boundary recent MFA");
}

#[tokio::test]
async fn notice_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture.server).await;
    let human = access_token(&fixture.server, &fixture.username, &fixture.password).await;
    let payload = json!({"title": "Maintenance notice", "content": "Service window"});

    let machine_create = fixture
        .server
        .post("/v1/admin/notices")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);

    let no_factor = fixture
        .server
        .post("/v1/admin/notices")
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
        .post("/v1/admin/notices")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let created_body = created.json::<Value>();
    let notice_id = created_body["data"]["id"]
        .as_str()
        .expect("notice id")
        .to_owned();
    assert_eq!(created_body["data"]["status"], "draft");

    let updated = fixture
        .server
        .put(&format!("/v1/admin/notices/{notice_id}"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"title": "Updated notice", "expected_version": 1}))
        .await;
    updated.assert_status_ok();
    assert_eq!(updated.json::<Value>()["data"]["title"], "Updated notice");

    let published = fixture
        .server
        .post(&format!("/v1/admin/notices/{notice_id}/publish"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"expected_version": 2}))
        .await;
    published.assert_status_ok();
    assert_eq!(published.json::<Value>()["data"]["status"], "published");

    let archived = fixture
        .server
        .post(&format!("/v1/admin/notices/{notice_id}/archive"))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    archived.assert_status_ok();
    assert_eq!(archived.json::<Value>()["data"]["status"], "archived");

    let deleted = fixture
        .server
        .delete(&format!("/v1/admin/notices/{notice_id}"))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    deleted.assert_status_ok();
    assert!(deleted.json::<Value>()["data"]["deleted_at"].is_string());

    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("notice audit logs");
    for event_type in [
        "notice.created",
        "notice.updated",
        "notice.published",
        "notice.archived",
        "notice.deleted",
    ] {
        assert!(
            logs.iter().any(|(event, audit_actor, detail, _)| {
                event == event_type
                    && audit_actor.as_deref() == Some(actor.as_str())
                    && detail
                        .as_deref()
                        .is_some_and(|value| value.contains(&notice_id))
            }),
            "missing notice audit actor for {event_type}"
        );
    }
}
