//! Fresh PostgreSQL 17 HTTP acceptance for verified CRL delivery.
//!
//! The route accepts public DER supplied by an external signer, binds it to
//! the current metadata snapshot, verifies the issuer signature, and returns
//! public PEM. No private key, CSR, or certificate bytes are persisted.

use axum::{http::header, http::StatusCode};
use axum_test::TestServer;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use keylo::{config::Config, db, models::RecordCertificateParams, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "private-ca-crl-http-machine";
const ADMIN_CLIENT_SECRET: &str = "PrivateCaCrlHttpMachine#123";
const SIGNED_CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const SIGNED_CRL_ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

struct Fixture {
    server: TestServer,
    username: String,
    password: String,
    organization_id: String,
    pool: PgPool,
}

async fn setup() -> Fixture {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("CRL HTTP acceptance requires TEST_DATABASE_URL");
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("private-ca-crl-http-{suffix}");
    let password = "PrivateCaCrlHttpHuman#123".to_owned();
    let organization_id = format!("private-ca-crl-http-org-{suffix}");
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
    .expect("CRL HTTP router must initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("CRL HTTP pool must initialize");
    create_organization(&pool, &organization_id, &suffix).await;
    Fixture {
        server: TestServer::new(app),
        username,
        password,
        organization_id,
        pool,
    }
}

async fn create_organization(pool: &PgPool, organization_id: &str, suffix: &str) {
    let tenant_id = format!("private-ca-crl-http-tenant-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Private CA CRL HTTP tenant")
    .execute(pool)
    .await
    .expect("CRL HTTP tenant must be created");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Private CA CRL HTTP organization")
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("CRL HTTP organization must be created");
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

async fn create_revoked_certificate(
    fixture: &Fixture,
    human: &str,
    label: &str,
    serial: &str,
) -> String {
    let domain = post_json(
        &fixture.server,
        "/v1/admin/private-ca/trust-domains",
        human,
        json!({
            "organization_id": fixture.organization_id,
            "name": format!("crl-delivery-{label}.test")
        }),
    )
    .await;
    let domain_id = domain["id"].as_str().expect("CRL domain id").to_owned();
    let profile = post_json(
        &fixture.server,
        "/v1/admin/private-ca/profiles",
        human,
        json!({
            "trust_domain_id": domain_id,
            "name": format!("crl-delivery-profile-{label}"),
            "version": 1,
            "profile_type": "machine"
        }),
    )
    .await;
    let profile_id = profile["id"].as_str().expect("CRL profile id");
    fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/profiles/{profile_id}/activate"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await
        .assert_status_ok();
    let provider = post_json(
        &fixture.server,
        "/v1/admin/private-ca/issuers",
        human,
        json!({
            "trust_domain_id": domain_id,
            "name": format!("crl-delivery-provider-{label}"),
            "provider_type": "synthetic"
        }),
    )
    .await;
    let enrollment = post_json(
        &fixture.server,
        "/v1/admin/private-ca/enrollments",
        human,
        json!({
            "trust_domain_id": domain_id,
            "profile_id": profile_id,
            "issuer_provider_id": provider["id"],
            "subject": format!("spiffe://{label}.test/workload/crl"),
            "idempotency_key": format!("crl-delivery-enrollment-{label}")
        }),
    )
    .await;
    let order = post_json(
        &fixture.server,
        "/v1/admin/private-ca/orders",
        human,
        json!({
            "enrollment_id": enrollment["id"],
            "request_digest": "44".repeat(32),
            "idempotency_key": format!("crl-delivery-order-{label}")
        }),
    )
    .await;
    let subject = format!("spiffe://{label}.test/workload/crl");
    let now = Utc::now().naive_utc();
    let certificate_sha256 = if serial == "01" {
        "cc".repeat(32)
    } else {
        "dd".repeat(32)
    };
    let issued = db::private_ca::record_issued_certificate(
        &fixture.pool,
        RecordCertificateParams {
            order_id: order["id"].as_str().expect("CRL order id"),
            serial_number: serial,
            certificate_sha256: &certificate_sha256,
            subject: &subject,
            not_before: now - Duration::minutes(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await
    .expect("CRL certificate metadata must be recorded");
    db::private_ca::revoke_certificate(
        &fixture.pool,
        keylo::models::RevokeCertificateParams {
            certificate_id: &issued.id,
            reason: "keyCompromise",
        },
    )
    .await
    .expect("CRL certificate metadata must be revoked")
    .expect("CRL revocation must be recorded");
    domain_id
}

fn valid_body() -> Value {
    json!({
        "crl_der_base64": STANDARD.encode(SIGNED_CRL_DER),
        "issuer_certificate_der_base64": STANDARD.encode(SIGNED_CRL_ISSUER_DER)
    })
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn private_ca_http_delivers_verified_crl_pem_with_human_boundary() {
    let fixture = setup().await;
    let human = human_token(&fixture).await;
    let machine = machine_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let domain_a = create_revoked_certificate(&fixture, &human, &format!("a-{suffix}"), "01").await;
    let domain_b = create_revoked_certificate(&fixture, &human, &format!("b-{suffix}"), "02").await;
    let path_a = format!("/v1/admin/private-ca/trust-domains/{domain_a}/crl/delivery");

    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .json(&valid_body())
            .await
            .status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {machine}"))
            .json(&valid_body())
            .await
            .status_code(),
        StatusCode::FORBIDDEN
    );
    let response = fixture
        .server
        .post(&path_a)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&valid_body())
        .await;
    response.assert_status_ok();
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-pem-file"
    );
    let body = response.text();
    assert!(body.starts_with("-----BEGIN X509 CRL-----\n"));
    assert!(!body.contains("PRIVATE KEY"));

    let path_b = format!("/v1/admin/private-ca/trust-domains/{domain_b}/crl/delivery");
    assert_eq!(
        fixture
            .server
            .post(&path_b)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&valid_body())
            .await
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    let mut tampered = valid_body();
    tampered["crl_der_base64"] = json!(STANDARD.encode([SIGNED_CRL_DER, &[0]].concat()));
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&tampered)
            .await
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    let mut wrong_issuer = valid_body();
    wrong_issuer["issuer_certificate_der_base64"] =
        json!(STANDARD.encode(include_bytes!("fixtures/root.der")));
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&wrong_issuer)
            .await
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    let mut unknown_field = valid_body();
    unknown_field["unexpected"] = json!(true);
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&unknown_field)
            .await
            .status_code(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}
