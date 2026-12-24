//! HTTP acceptance for the T4.1 private CA metadata control plane.
//!
//! The test uses a fresh PostgreSQL 17 database. The handlers persist only
//! lifecycle metadata; no certificate or private key material is generated.

use axum::{http::header, http::StatusCode};
use axum_test::TestServer;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, NaiveDateTime, Utc};
use keylo::{config::Config, db, models::RecordCertificateParams, startup};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

const ADMIN_CLIENT_ID: &str = "private-ca-http-machine";
const ADMIN_CLIENT_SECRET: &str = "PrivateCaHttpMachine#123";
const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");

struct Fixture {
    server: TestServer,
    username: String,
    password: String,
    organization_a: String,
    organization_b: String,
    pool: PgPool,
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
        pool,
    }
}

fn fixture_certificate_metadata() -> (String, String, String, NaiveDateTime, NaiveDateTime) {
    let (remaining, leaf) = X509Certificate::from_der(LEAF_DER).expect("leaf fixture parses");
    assert!(remaining.is_empty());
    let to_naive = |timestamp| {
        chrono::DateTime::<Utc>::from_timestamp(timestamp, 0)
            .expect("fixture timestamp must be representable")
            .naive_utc()
    };
    (
        leaf.tbs_certificate.raw_serial_as_string(),
        hex::encode(Sha256::digest(LEAF_DER)),
        leaf.subject().to_string(),
        to_naive(leaf.validity.not_before.timestamp()),
        to_naive(leaf.validity.not_after.timestamp()),
    )
}

fn fixture_chain_pem() -> String {
    let mut output = String::new();
    for der in [ROOT_DER, INTERMEDIATE_DER, LEAF_DER] {
        output.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in STANDARD.encode(der).as_bytes().chunks(64) {
            output.push_str(std::str::from_utf8(chunk).expect("base64 is UTF-8"));
            output.push('\n');
        }
        output.push_str("-----END CERTIFICATE-----\n");
    }
    output
}

struct DeliveryMetadata {
    serial_number: String,
    certificate_sha256: String,
    subject: String,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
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

    let root_digest = "a".repeat(64);
    let pinned_issuer = post_json(
        &fixture.server,
        "/v1/admin/private-ca/issuers",
        &human,
        json!({
            "trust_domain_id": domain_a_id,
            "name": format!("pinned-{suffix}"),
            "provider_type": "external",
            "trusted_root_sha256": root_digest
        }),
    )
    .await;
    assert_eq!(pinned_issuer["trusted_root_sha256"], root_digest);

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

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn private_ca_http_serves_metadata_only_crl_for_human_admin() {
    let fixture = setup().await;
    let human = human_token(&fixture).await;
    let machine = machine_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let domain_a = post_json(
        &fixture.server,
        "/v1/admin/private-ca/trust-domains",
        &human,
        json!({
            "organization_id": fixture.organization_a,
            "name": format!("crl-a-{suffix}.test")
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
            "name": format!("crl-b-{suffix}.test")
        }),
    )
    .await;
    let domain_b_id = domain_b["id"].as_str().expect("domain B id").to_owned();
    let certificate_a =
        create_revoked_crl_certificate(&fixture, &human, &domain_a_id, &format!("a-{suffix}"))
            .await;
    let certificate_b =
        create_revoked_crl_certificate(&fixture, &human, &domain_b_id, &format!("b-{suffix}"))
            .await;

    let path_a = format!("/v1/admin/private-ca/trust-domains/{domain_a_id}/crl");
    assert_eq!(
        fixture.server.get(&path_a).await.status_code(),
        StatusCode::UNAUTHORIZED
    );
    let machine_response = fixture
        .server
        .get(&path_a)
        .add_header("Authorization", format!("Bearer {machine}"))
        .await;
    assert_eq!(machine_response.status_code(), StatusCode::FORBIDDEN);

    let response_a = fixture
        .server
        .get(&path_a)
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    response_a.assert_status_ok();
    let snapshot_a = response_a.json::<Value>();
    assert_eq!(snapshot_a["trust_domain_id"], domain_a_id);
    assert_eq!(snapshot_a["trust_domain"], domain_a["name"]);
    assert_eq!(snapshot_a["organization_id"], fixture.organization_a);
    assert_eq!(snapshot_a["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(snapshot_a["entries"][0]["certificate_id"], certificate_a);
    assert_ne!(snapshot_a["entries"][0]["certificate_id"], certificate_b);
    for forbidden in [
        "PRIVATE KEY",
        "CERTIFICATE REQUEST",
        "BEGIN X509 CRL",
        "der",
    ] {
        assert!(!snapshot_a.to_string().contains(forbidden));
    }

    let path_b = format!("/v1/admin/private-ca/trust-domains/{domain_b_id}/crl");
    let response_b = fixture
        .server
        .get(&path_b)
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    response_b.assert_status_ok();
    let snapshot_b = response_b.json::<Value>();
    assert_eq!(snapshot_b["trust_domain_id"], domain_b_id);
    assert_eq!(snapshot_b["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(snapshot_b["entries"][0]["certificate_id"], certificate_b);
    assert_ne!(snapshot_b["entries"][0]["certificate_id"], certificate_a);

    fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/trust-domains/{domain_a_id}/disable"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await
        .assert_status_ok();
    let disabled = fixture
        .server
        .get(&path_a)
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    assert_eq!(disabled.status_code(), StatusCode::NOT_FOUND);
    let unknown = fixture
        .server
        .get("/v1/admin/private-ca/trust-domains/missing-domain/crl")
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    assert_eq!(unknown.status_code(), StatusCode::NOT_FOUND);
    let invalid = fixture
        .server
        .get(&format!(
            "/v1/admin/private-ca/trust-domains/{}/crl",
            "x".repeat(256)
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await;
    assert_eq!(invalid.status_code(), StatusCode::BAD_REQUEST);
}

async fn create_revoked_crl_certificate(
    fixture: &Fixture,
    human: &str,
    trust_domain_id: &str,
    label: &str,
) -> String {
    let profile = post_json(
        &fixture.server,
        "/v1/admin/private-ca/profiles",
        human,
        json!({
            "trust_domain_id": trust_domain_id,
            "name": format!("crl-profile-{label}"),
            "version": 1,
            "profile_type": "machine"
        }),
    )
    .await;
    let profile_id = profile["id"].as_str().expect("CRL profile id").to_owned();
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
            "trust_domain_id": trust_domain_id,
            "name": format!("crl-provider-{label}"),
            "provider_type": "synthetic"
        }),
    )
    .await;
    let provider_id = provider["id"].as_str().expect("CRL provider id").to_owned();
    let subject = format!("spiffe://{label}.test/workload/crl");
    let enrollment = post_json(
        &fixture.server,
        "/v1/admin/private-ca/enrollments",
        human,
        json!({
            "trust_domain_id": trust_domain_id,
            "profile_id": profile_id,
            "issuer_provider_id": provider_id,
            "subject": subject,
            "idempotency_key": format!("crl-enrollment-{label}")
        }),
    )
    .await;
    let enrollment_id = enrollment["id"]
        .as_str()
        .expect("CRL enrollment id")
        .to_owned();
    let order = post_json(
        &fixture.server,
        "/v1/admin/private-ca/orders",
        human,
        json!({
            "enrollment_id": enrollment_id,
            "request_digest": "33".repeat(32),
            "idempotency_key": format!("crl-order-{label}")
        }),
    )
    .await;
    let order_id = order["id"].as_str().expect("CRL order id").to_owned();
    let serial = format!("crl-serial-{label}");
    let digest = "bb".repeat(32);
    let now = Utc::now().naive_utc();
    let issued = db::private_ca::record_issued_certificate(
        &fixture.pool,
        RecordCertificateParams {
            order_id: &order_id,
            serial_number: &serial,
            certificate_sha256: &digest,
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
    issued.id
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn private_ca_http_delivers_verified_pem_chain_without_private_material() {
    let fixture = setup().await;
    let human = human_token(&fixture).await;
    let machine = machine_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (serial_number, certificate_sha256, subject, not_before, not_after) =
        fixture_certificate_metadata();
    let metadata = DeliveryMetadata {
        serial_number,
        certificate_sha256,
        subject,
        not_before,
        not_after,
    };
    let certificate_id = create_delivery_certificate(&fixture, &human, &suffix, &metadata).await;
    let chain_pem = fixture_chain_pem();
    assert_delivery_response(&fixture, &human, &machine, &certificate_id, &chain_pem).await;
    assert_sensitive_payload_rejected(&fixture, &human, &certificate_id).await;
}

async fn create_delivery_certificate(
    fixture: &Fixture,
    human: &str,
    suffix: &str,
    metadata: &DeliveryMetadata,
) -> String {
    let domain = post_json(
        &fixture.server,
        "/v1/admin/private-ca/trust-domains",
        human,
        json!({
            "organization_id": fixture.organization_a.clone(),
            "name": format!("delivery-{suffix}.test")
        }),
    )
    .await;
    let domain_id = domain["id"].as_str().expect("delivery domain id");
    let profile = post_json(
        &fixture.server,
        "/v1/admin/private-ca/profiles",
        human,
        json!({
            "trust_domain_id": domain_id,
            "name": format!("delivery-profile-{suffix}"),
            "version": 1,
            "profile_type": "server"
        }),
    )
    .await;
    let profile_id = profile["id"].as_str().expect("delivery profile id");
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
            "name": format!("delivery-provider-{suffix}"),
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
            "subject": metadata.subject,
            "idempotency_key": format!("delivery-enrollment-{suffix}")
        }),
    )
    .await;
    let order = post_json(
        &fixture.server,
        "/v1/admin/private-ca/orders",
        human,
        json!({
            "enrollment_id": enrollment["id"],
            "request_digest": "22".repeat(32),
            "idempotency_key": format!("delivery-order-{suffix}")
        }),
    )
    .await;
    let issued = db::private_ca::record_issued_certificate(
        &fixture.pool,
        RecordCertificateParams {
            order_id: order["id"].as_str().expect("delivery order id"),
            serial_number: &metadata.serial_number,
            certificate_sha256: &metadata.certificate_sha256,
            subject: &metadata.subject,
            not_before: metadata.not_before,
            not_after: metadata.not_after,
        },
    )
    .await
    .expect("fixture metadata must be recorded");
    issued.id
}

async fn assert_delivery_response(
    fixture: &Fixture,
    human: &str,
    machine: &str,
    certificate_id: &str,
    chain_pem: &str,
) {
    let machine_response = fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/certificates/{}/delivery",
            certificate_id
        ))
        .add_header("Authorization", format!("Bearer {machine}"))
        .json(&json!({"certificate_chain_pem": chain_pem}))
        .await;
    assert_eq!(machine_response.status_code(), StatusCode::FORBIDDEN);

    let response = fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/certificates/{}/delivery",
            certificate_id
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({"certificate_chain_pem": chain_pem}))
        .await;
    response.assert_status_ok();
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("delivery content type"),
        "application/pem-certificate-chain"
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .expect("delivery disposition"),
        "attachment; filename=\"certificate-chain.pem\""
    );
    let body = response.text();
    assert!(body.contains("-----BEGIN CERTIFICATE-----"));
    assert!(!body.contains("PRIVATE KEY"));
    assert!(!body.contains("CERTIFICATE REQUEST"));
}

async fn assert_sensitive_payload_rejected(fixture: &Fixture, human: &str, certificate_id: &str) {
    let private_key = fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/certificates/{}/delivery",
            certificate_id
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&json!({
            "certificate_chain_pem": "-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----"
        }))
        .await;
    assert_eq!(private_key.status_code(), StatusCode::BAD_REQUEST);
}
