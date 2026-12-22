//! HTTP acceptance for the T4.1 private CA metadata control plane.
//!
//! The test uses a fresh PostgreSQL 17 database. The handlers persist only
//! lifecycle metadata; no certificate or private key material is generated.

use axum_test::TestServer;
use chrono::{Duration, Utc};
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "private-ca-http-machine";
const ADMIN_CLIENT_SECRET: &str = "PrivateCaHttpMachine#123";

struct Fixture {
    server: TestServer,
    username: String,
    password: String,
    organization_a: String,
    organization_b: String,
}

async fn setup() -> Fixture {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("private CA HTTP acceptance requires TEST_DATABASE_URL");
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("private-ca-http-{suffix}");
    let password = "PrivateCaHttpHuman#123".to_owned();
    let organization_a = format!("private-ca-http-org-a-{suffix}");
    let organization_b = format!("private-ca-http-org-b-{suffix}");
    let config = Config {
        environment: "test".to_owned(),
        database_url: database_url.clone(),
        redis_url: None,
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.clone()),
        mfa_require_for_admins: false,
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await
    .expect("private CA HTTP router must initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("private CA HTTP pool must initialize");
    create_organization(&pool, &organization_a, &suffix, "a").await;
    create_organization(&pool, &organization_b, &suffix, "b").await;
    Fixture {
        server: TestServer::new(app),
        username,
        password,
        organization_a,
        organization_b,
    }
}

async fn create_organization(pool: &PgPool, organization_id: &str, suffix: &str, label: &str) {
    let tenant_id = format!("private-ca-http-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("Private CA HTTP tenant {label}"))
    .execute(pool)
    .await
    .expect("acceptance tenant must be created");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("Private CA HTTP organization {label}"))
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("acceptance organization must be created");
}

async fn human_token(fixture: &Fixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": fixture.username,
            "client_secret": fixture.password
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("human token must be returned")
        .to_owned()
}

async fn machine_token(fixture: &Fixture) -> String {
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
        .expect("machine token must be returned")
        .to_owned()
}

async fn post_json(server: &TestServer, path: &str, token: &str, body: Value) -> Value {
    let response = server
        .post(path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&body)
        .await;
    response.assert_status_ok();
    response.json()
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn private_ca_http_lifecycle_enforces_human_scope_and_idempotency() {
    let fixture = setup().await;
    let human = human_token(&fixture).await;
    let machine = machine_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();

    let machine_denied = fixture
        .server
        .post("/v1/admin/private-ca/trust-domains")
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({
            "organization_id": fixture.organization_a,
            "name": format!("machine-denied-{suffix}.test")
        }))
        .await;
    assert_eq!(machine_denied.status_code(), 403);

    let domain_a = post_json(
        &fixture.server,
        "/v1/admin/private-ca/trust-domains",
        &human,
        json!({
            "organization_id": fixture.organization_a,
            "name": format!("org-a-{suffix}.test")
        }),
    )
    .await;
    let domain_a_id = domain_a["id"].as_str().expect("domain A id").to_owned();
    let domain_b = post_json(
        &fixture.server,
        "/v1/admin/private-ca/trust-domains",
        &human,
        json!({
            "organization_id": fixture.organization_b,
            "name": format!("org-b-{suffix}.test")
        }),
    )
    .await;
    let domain_b_id = domain_b["id"].as_str().expect("domain B id").to_owned();

    let profile = post_json(
        &fixture.server,
        "/v1/admin/private-ca/profiles",
        &human,
        json!({
            "trust_domain_id": domain_a_id,
            "name": format!("machine-{suffix}"),
            "version": 1,
            "profile_type": "machine"
        }),
    )
    .await;
    let profile_id = profile["id"].as_str().expect("profile id").to_owned();
    let activated = fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/profiles/{profile_id}/activate"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    activated.assert_status_ok();

    let provider = post_json(
        &fixture.server,
        "/v1/admin/private-ca/issuers",
        &human,
        json!({
            "trust_domain_id": domain_a_id,
            "name": format!("synthetic-{suffix}"),
            "provider_type": "synthetic"
        }),
    )
    .await;
    let provider_id = provider["id"].as_str().expect("provider id").to_owned();
    let enrollment_body = json!({
        "trust_domain_id": domain_a_id,
        "profile_id": profile_id,
        "issuer_provider_id": provider_id,
        "subject": format!("spiffe://org-a-{suffix}.test/workload/private-ca"),
        "idempotency_key": format!("enrollment-{suffix}")
    });
    let enrollment = post_json(
        &fixture.server,
        "/v1/admin/private-ca/enrollments",
        &human,
        enrollment_body.clone(),
    )
    .await;
    let enrollment_id = enrollment["id"].as_str().expect("enrollment id").to_owned();
    let duplicate_enrollment = post_json(
        &fixture.server,
        "/v1/admin/private-ca/enrollments",
        &human,
        enrollment_body,
    )
    .await;
    assert_eq!(duplicate_enrollment["id"], enrollment["id"]);

    let cross_organization = fixture
        .server
        .post("/v1/admin/private-ca/enrollments")
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "trust_domain_id": domain_b_id,
            "profile_id": profile_id,
            "issuer_provider_id": provider_id,
            "subject": format!("spiffe://org-b-{suffix}.test/workload/private-ca"),
            "idempotency_key": format!("cross-org-{suffix}")
        }))
        .await;
    assert_eq!(cross_organization.status_code(), 400);

    let order = post_json(
        &fixture.server,
        "/v1/admin/private-ca/orders",
        &human,
        json!({
            "enrollment_id": enrollment_id,
            "request_digest": "11".repeat(32),
            "idempotency_key": format!("order-{suffix}")
        }),
    )
    .await;
    let order_id = order["id"].as_str().expect("order id").to_owned();
    let now = Utc::now();
    let certificate = post_json(
        &fixture.server,
        "/v1/admin/private-ca/certificates",
        &human,
        json!({
            "order_id": order_id,
            "serial_number": format!("serial-{suffix}"),
            "certificate_sha256": "aa".repeat(32),
            "subject": format!("spiffe://org-a-{suffix}.test/workload/private-ca"),
            "not_before": (now - Duration::minutes(1)).to_rfc3339(),
            "not_after": (now + Duration::hours(1)).to_rfc3339()
        }),
    )
    .await;
    let certificate_id = certificate["id"]
        .as_str()
        .expect("certificate id")
        .to_owned();
    let revoked = fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/certificates/{certificate_id}/revoke"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"reason": "HTTP acceptance revoke"}))
        .await;
    revoked.assert_status_ok();
    assert_eq!(revoked.json::<Value>()["certificate_id"], certificate_id);
}
