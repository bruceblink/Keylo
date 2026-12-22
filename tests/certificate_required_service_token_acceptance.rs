//! HTTP acceptance for certificate-required service clients.
//!
//! The test is ignored by default. It uses PostgreSQL 17 and OpenSSL to prove
//! that a required service cannot use the public client-secret fallback and
//! that only an active mTLS certificate binding can issue its token.

#[path = "support/certificate_bound_http.rs"]
mod support;

use chrono::{Duration, Utc};
use keylo::{
    db,
    models::CreateMachineCertificateBindingParams,
    mtls_identity::parse_spiffe_uri,
    routes::machine_workload::{MACHINE_BOUND_RESOURCE_AUDIENCE, MACHINE_BOUND_RESOURCE_SCOPE},
    startup,
};
use serde_json::json;
use sqlx::PgPool;
use std::{net::SocketAddr, path::Path};
use support::{
    certificate_sha256, jwt_payload, machine_http, response_json, seed_service, start_servers,
    test_config, CertificateFixture, MachineHttpRequest,
};

async fn issue_token(
    address: SocketAddr,
    ca: &Path,
    certificate: &Path,
    key: &Path,
    body: &str,
) -> Result<String, String> {
    machine_http(
        address,
        ca,
        Some(certificate),
        Some(key),
        MachineHttpRequest::new("POST", "/v1/machine/service-token", None, Some(body)),
    )
    .await
}

async fn access_resource(
    address: SocketAddr,
    ca: &Path,
    certificate: &Path,
    key: &Path,
    token: &str,
) -> Result<String, String> {
    machine_http(
        address,
        ca,
        Some(certificate),
        Some(key),
        MachineHttpRequest::new("GET", "/v1/machine/bound-resource", Some(token), None),
    )
    .await
}

async fn create_binding(
    pool: &PgPool,
    principal_id: &str,
    certificate: &std::path::Path,
    workload: &str,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
) -> String {
    let workload_path = format!("/workload/{workload}");
    let uri_san = parse_spiffe_uri(&format!("spiffe://example.test{workload_path}"))
        .expect("SPIFFE URI must parse")
        .canonical_uri();
    let certificate_sha256 = certificate_sha256(certificate);
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id,
            organization_id: None,
            trust_domain: "example.test",
            workload_path: &workload_path,
            uri_san: &uri_san,
            certificate_sha256: &certificate_sha256,
            not_before,
            not_after,
        },
    )
    .await
    .expect("certificate binding must be created");
    binding.id
}

#[tokio::test]
#[ignore = "requires local Docker PostgreSQL 17 and OpenSSL"]
async fn certificate_required_service_token_rejects_fallback_and_stale_bindings() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must explicitly name PostgreSQL 17");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("PostgreSQL 17 must be reachable");
    db::run_migrations(&pool)
        .await
        .expect("migrations must succeed");
    let (service_id, secret) = seed_service(&pool, true).await;
    let principal_id: String = sqlx::query_scalar(
        "SELECT id FROM principals WHERE principal_type = 'service' AND ref_id = $1",
    )
    .bind(&service_id)
    .fetch_one(&pool)
    .await
    .expect("required service Principal must exist");

    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (server_certificate, server_key) = fixture.leaf(
        "required-server",
        &ca,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_a, client_a_key) = fixture.leaf(
        "required-a",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/a",
    );
    let (client_b, client_b_key) = fixture.leaf(
        "required-b",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/b",
    );
    let (client_c, client_c_key) = fixture.leaf(
        "required-c-expired-binding",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/c",
    );
    let (client_d, client_d_key) = fixture.leaf(
        "required-d-disabled-binding",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/d",
    );
    let (client_e, client_e_key) = fixture.leaf(
        "required-e-expiring-binding",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/e",
    );
    let now = Utc::now().naive_utc();
    let binding_a = create_binding(
        &pool,
        &principal_id,
        &client_a,
        "a",
        now - Duration::minutes(1),
        now + Duration::hours(1),
    )
    .await;
    create_binding(
        &pool,
        &principal_id,
        &client_c,
        "c",
        now - Duration::hours(2),
        now - Duration::minutes(1),
    )
    .await;
    let binding_d = create_binding(
        &pool,
        &principal_id,
        &client_d,
        "d",
        now - Duration::minutes(1),
        now + Duration::hours(1),
    )
    .await;
    let binding_e = create_binding(
        &pool,
        &principal_id,
        &client_e,
        "e",
        now - Duration::minutes(1),
        now + Duration::hours(1),
    )
    .await;

    let routers = startup::init_runtime_routers_with_db(test_config(&database_url), &database_url)
        .await
        .expect("runtime routers must initialize");
    let (public_addr, machine_addr, public_task, machine_task) =
        start_servers(routers, &server_certificate, &server_key, &ca).await;
    let request = json!({
        "service_id": service_id,
        "service_secret": secret,
        "audience": MACHINE_BOUND_RESOURCE_AUDIENCE,
        "scope": MACHINE_BOUND_RESOURCE_SCOPE
    });

    let public = reqwest::Client::new()
        .post(format!("http://{public_addr}/v1/service/token"))
        .json(&request)
        .send()
        .await
        .expect("public fallback request must complete");
    assert!(
        public.status() == reqwest::StatusCode::UNAUTHORIZED
            || public.status() == reqwest::StatusCode::FORBIDDEN
    );

    let request_body = request.to_string();
    let valid = issue_token(machine_addr, &ca, &client_a, &client_a_key, &request_body)
        .await
        .expect("matching certificate request must complete");
    assert!(valid.starts_with("HTTP/1.1 200"), "valid response: {valid}");
    let token = response_json(&valid)["access_token"]
        .as_str()
        .expect("valid response must include token")
        .to_owned();
    assert_eq!(token.split('.').count(), 3);
    assert_eq!(
        jwt_payload(&token)["cnf"]["x5t#S256"]
            .as_str()
            .map(str::len),
        Some(43)
    );
    let valid_resource = access_resource(machine_addr, &ca, &client_a, &client_a_key, &token)
        .await
        .expect("matching certificate resource request must complete");
    assert!(valid_resource.starts_with("HTTP/1.1 200"));

    let other = issue_token(machine_addr, &ca, &client_b, &client_b_key, &request_body)
        .await
        .expect("same CA but unbound certificate request must complete");
    assert!(other.starts_with("HTTP/1.1 401") || other.starts_with("HTTP/1.1 403"));
    let expired = issue_token(machine_addr, &ca, &client_c, &client_c_key, &request_body)
        .await
        .expect("expired binding request must complete");
    assert!(expired.starts_with("HTTP/1.1 401") || expired.starts_with("HTTP/1.1 403"));

    let disabled_valid = issue_token(machine_addr, &ca, &client_d, &client_d_key, &request_body)
        .await
        .expect("active binding request must complete");
    assert!(disabled_valid.starts_with("HTTP/1.1 200"));
    let disabled_token = response_json(&disabled_valid)["access_token"]
        .as_str()
        .expect("disabled binding token must exist")
        .to_owned();
    assert!(
        access_resource(machine_addr, &ca, &client_d, &client_d_key, &disabled_token,)
            .await
            .expect("active disabled-binding resource request must complete")
            .starts_with("HTTP/1.1 200")
    );
    db::disable_machine_certificate_binding(&pool, &binding_d, Some("acceptance"))
        .await
        .expect("binding must be disabled");
    let disabled = issue_token(machine_addr, &ca, &client_d, &client_d_key, &request_body)
        .await
        .expect("disabled binding request must complete");
    assert!(disabled.starts_with("HTTP/1.1 401") || disabled.starts_with("HTTP/1.1 403"));
    let disabled_resource =
        access_resource(machine_addr, &ca, &client_d, &client_d_key, &disabled_token)
            .await
            .expect("disabled binding resource request must complete");
    assert!(
        disabled_resource.starts_with("HTTP/1.1 401")
            || disabled_resource.starts_with("HTTP/1.1 403")
    );

    let expiring_valid = issue_token(machine_addr, &ca, &client_e, &client_e_key, &request_body)
        .await
        .expect("expiring binding request must complete");
    assert!(expiring_valid.starts_with("HTTP/1.1 200"));
    let expiring_token = response_json(&expiring_valid)["access_token"]
        .as_str()
        .expect("expiring binding token must exist")
        .to_owned();
    assert!(
        access_resource(machine_addr, &ca, &client_e, &client_e_key, &expiring_token,)
            .await
            .expect("active expiring-binding resource request must complete")
            .starts_with("HTTP/1.1 200")
    );
    sqlx::query(
        "UPDATE machine_certificate_bindings
         SET not_after = NOW() - INTERVAL '1 minute'
         WHERE id = $1",
    )
    .bind(&binding_e)
    .execute(&pool)
    .await
    .expect("binding expiry must be applied");
    let expired_resource =
        access_resource(machine_addr, &ca, &client_e, &client_e_key, &expiring_token)
            .await
            .expect("expired binding resource request must complete");
    assert!(
        expired_resource.starts_with("HTTP/1.1 401")
            || expired_resource.starts_with("HTTP/1.1 403")
    );

    db::revoke_machine_certificate_binding(&pool, &binding_a, Some("acceptance"))
        .await
        .expect("binding must be revoked");
    let revoked = issue_token(machine_addr, &ca, &client_a, &client_a_key, &request_body)
        .await
        .expect("revoked binding request must complete");
    assert!(revoked.starts_with("HTTP/1.1 401") || revoked.starts_with("HTTP/1.1 403"));
    let revoked_resource = access_resource(machine_addr, &ca, &client_a, &client_a_key, &token)
        .await
        .expect("revoked binding resource request must complete");
    assert!(
        revoked_resource.starts_with("HTTP/1.1 401")
            || revoked_resource.starts_with("HTTP/1.1 403")
    );

    public_task.abort();
    machine_task.abort();
    let _ = public_task.await;
    let _ = machine_task.await;
}
