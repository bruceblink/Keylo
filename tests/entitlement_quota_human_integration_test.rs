use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "entitlement-quota-boundary-admin";
const ADMIN_CLIENT_SECRET: &str = "EntitlementQuotaBoundary#123";

struct BoundaryFixture {
    server: TestServer,
    pool: PgPool,
    username: String,
    password: String,
}

async fn setup_fixture() -> BoundaryFixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("entitlement/quota HTTP tests require TEST_DATABASE_URL");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();
    let username = format!("entitlement-quota-boundary-{suffix}");
    let password = "EntitlementQuotaBoundary#123".to_owned();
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
    .expect("entitlement/quota boundary router should initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("entitlement/quota boundary pool should initialize");
    BoundaryFixture {
        server: TestServer::new(app),
        pool,
        username,
        password,
    }
}

async fn create_tenants(pool: &PgPool, suffix: &str) -> (String, String) {
    let tenant_a = format!("entitlement-quota-tenant-a-{suffix}");
    let tenant_b = format!("entitlement-quota-tenant-b-{suffix}");
    let organization_a = format!("entitlement-quota-org-a-{suffix}");
    let organization_b = format!("entitlement-quota-org-b-{suffix}");
    let mut transaction = pool.begin().await.expect("tenant fixture transaction");
    db::set_global_scope(&mut transaction)
        .await
        .expect("tenant fixture global scope");
    for (tenant_id, organization_id, label) in [
        (&tenant_a, &organization_a, "A"),
        (&tenant_b, &organization_b, "B"),
    ] {
        sqlx::query(
            "INSERT INTO tenants (id, slug, name, status)
             VALUES ($1, $2, $3, 'active')",
        )
        .bind(tenant_id)
        .bind(format!("{tenant_id}-slug"))
        .bind(format!("Entitlement quota Tenant {label}"))
        .execute(&mut *transaction)
        .await
        .expect("tenant fixture tenant");
        sqlx::query(
            "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
             VALUES ($1, $2, $3, 'customer', 'active', $4)",
        )
        .bind(organization_id)
        .bind(format!("{organization_id}-slug"))
        .bind(format!("Entitlement quota Organization {label}"))
        .bind(tenant_id)
        .execute(&mut *transaction)
        .await
        .expect("tenant fixture organization");
    }
    transaction.commit().await.expect("tenant fixture commit");
    (tenant_a, tenant_b)
}

async fn human_token(fixture: &BoundaryFixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .add_header("User-Agent", "EntitlementQuotaBoundary/human")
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
        .expect("boundary user lookup")
        .expect("boundary user exists");
    let totp = db::get_totp_credential(&fixture.pool, &user.id)
        .await
        .expect("boundary TOTP lookup");
    if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
        db::save_pending_totp_credential(
            &fixture.pool,
            &user.id,
            "entitlement-quota-boundary-seed",
        )
        .await
        .expect("boundary TOTP enrollment");
        assert!(db::enable_totp_credential(&fixture.pool, &user.id, 0)
            .await
            .expect("boundary TOTP enablement"));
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
    .expect("boundary recent MFA");
}

async fn assert_audit_actor(fixture: &BoundaryFixture, events: &[&str]) {
    let actor = format!("user:{}", fixture.username);
    let logs = db::get_recent_audit_logs(&fixture.pool, 100)
        .await
        .expect("entitlement/quota audit logs");
    for event in events {
        assert!(logs.iter().any(|(event_type, audit_actor, _, _)| {
            event_type == event && audit_actor.as_deref() == Some(actor.as_str())
        }));
    }
}

#[tokio::test]
async fn entitlement_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, tenant_b) = create_tenants(&fixture.pool, &suffix).await;
    let payload = json!({
        "tenant_id": tenant_a,
        "entitlement_key": format!("feature.boundary-{suffix}"),
    });

    let machine_create = fixture
        .server
        .post("/v1/admin/entitlements")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);
    let no_factor_create = fixture
        .server
        .post("/v1/admin/entitlements")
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
        .post("/v1/admin/entitlements")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let entitlement_id = created.json::<Value>()["data"]["id"]
        .as_str()
        .expect("entitlement id")
        .to_owned();
    let updated = fixture
        .server
        .put(&format!("/v1/admin/entitlements/{entitlement_id}"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"status": "disabled"}))
        .await;
    updated.assert_status_ok();
    assert_eq!(updated.json::<Value>()["data"]["status"], "disabled");

    let invalid_tenant = fixture
        .server
        .post("/v1/admin/entitlements")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "tenant_id": format!("missing-{suffix}"),
            "entitlement_key": format!("feature.missing-{suffix}"),
        }))
        .await;
    assert_eq!(invalid_tenant.status_code(), 404);
    assert_ne!(tenant_a, tenant_b);
    assert_audit_actor(
        &fixture,
        &["entitlement.created", "entitlement.status_changed"],
    )
    .await;
}

#[tokio::test]
async fn quota_mutations_require_human_recent_factor_and_audit_actor() {
    let fixture = setup_fixture().await;
    let machine = machine_token(&fixture).await;
    let human = human_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, tenant_b) = create_tenants(&fixture.pool, &suffix).await;
    let payload = json!({
        "tenant_id": tenant_a,
        "quota_key": format!("worker.boundary-{suffix}"),
        "limit_value": 5,
    });

    let machine_create = fixture
        .server
        .post("/v1/admin/quotas")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&payload)
        .await;
    assert_eq!(machine_create.status_code(), 403);
    let no_factor_create = fixture
        .server
        .post("/v1/admin/quotas")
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
        .post("/v1/admin/quotas")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&payload)
        .await;
    created.assert_status_ok();
    let quota_id = created.json::<Value>()["data"]["id"]
        .as_str()
        .expect("quota id")
        .to_owned();
    let updated = fixture
        .server
        .put(&format!("/v1/admin/quotas/{quota_id}"))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"limit_value": 7, "status": "disabled"}))
        .await;
    updated.assert_status_ok();
    assert_eq!(updated.json::<Value>()["data"]["limit_value"], 7);
    assert_eq!(updated.json::<Value>()["data"]["status"], "disabled");

    let invalid_tenant = fixture
        .server
        .post("/v1/admin/quotas")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "tenant_id": format!("missing-{suffix}"),
            "quota_key": format!("worker.missing-{suffix}"),
            "limit_value": 1,
        }))
        .await;
    assert_eq!(invalid_tenant.status_code(), 404);
    assert_ne!(tenant_a, tenant_b);
    assert_audit_actor(&fixture, &["quota.created", "quota.status_changed"]).await;
}
