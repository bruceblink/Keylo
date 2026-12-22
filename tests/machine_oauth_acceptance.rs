//! HTTP acceptance for the isolated OAuth 2.0 mTLS client-credentials entry.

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
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{net::SocketAddr, path::Path};
use support::{
    certificate_sha256, jwt_payload, machine_http, response_json, seed_service, start_servers,
    test_config, CertificateFixture, MachineHttpRequest,
};

async fn create_binding(
    pool: &PgPool,
    principal_id: &str,
    certificate: &Path,
    workload: &str,
) -> String {
    let workload_path = format!("/workload/{workload}");
    let uri_san = parse_spiffe_uri(&format!("spiffe://example.test{workload_path}"))
        .expect("SPIFFE URI must parse")
        .canonical_uri();
    let certificate_sha256 = certificate_sha256(certificate);
    db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id,
            organization_id: None,
            trust_domain: "example.test",
            workload_path: &workload_path,
            uri_san: &uri_san,
            certificate_sha256: &certificate_sha256,
            not_before: Utc::now().naive_utc() - Duration::minutes(1),
            not_after: Utc::now().naive_utc() + Duration::hours(1),
        },
    )
    .await
    .expect("OAuth certificate binding must be created")
    .id
}

async fn oauth_form(
    address: SocketAddr,
    ca: &Path,
    certificate: Option<&Path>,
    key: Option<&Path>,
    body: &str,
) -> Result<String, String> {
    machine_http(
        address,
        ca,
        certificate,
        key,
        MachineHttpRequest::new("POST", "/v1/machine/oauth/token", None, Some(body)),
    )
    .await
}

async fn resource_request(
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

#[tokio::test]
#[ignore = "requires local Docker PostgreSQL 17 and OpenSSL"]
async fn machine_oauth_mtls_discovery_and_client_credentials_matrix() {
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
    .expect("service Principal must exist");

    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (server_certificate, server_key) =
        fixture.leaf("oauth-server", &ca, &ca_key, "serverAuth", "DNS:localhost");
    let (client, client_key) = fixture.leaf(
        "oauth-client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/oauth",
    );
    let (client_b, client_b_key) = fixture.leaf(
        "oauth-client-b",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/oauth-b",
    );
    let (wrong_client, wrong_client_key) = fixture.leaf(
        "oauth-wrong-client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/wrong",
    );
    let binding_a = create_binding(&pool, &principal_id, &client, "oauth").await;
    let binding_b = create_binding(&pool, &principal_id, &client_b, "oauth-b").await;
    let routers = startup::init_runtime_routers_with_db(test_config(&database_url), &database_url)
        .await
        .expect("runtime routers must initialize");
    let (public_addr, machine_addr, public_task, machine_task) =
        start_servers(routers, &server_certificate, &server_key, &ca).await;

    let discovery = machine_http(
        machine_addr,
        &ca,
        Some(&client),
        Some(&client_key),
        MachineHttpRequest::new("GET", "/.well-known/oauth-authorization-server", None, None),
    )
    .await
    .expect("machine Discovery request must complete");
    assert!(
        discovery.starts_with("HTTP/1.1 200"),
        "Discovery: {discovery}"
    );
    let metadata = response_json(&discovery);
    assert_eq!(metadata["issuer"], test_config(&database_url).jwt_issuer);
    assert_eq!(metadata["token_endpoint"], "/v1/machine/oauth/token");
    assert_eq!(
        metadata["grant_types_supported"],
        json!(["client_credentials"])
    );
    assert_eq!(
        metadata["token_endpoint_auth_methods_supported"],
        json!(["tls_client_auth"])
    );
    assert!(metadata["scopes_supported"]
        .as_array()
        .is_some_and(|values| values
            .iter()
            .any(|value| value == MACHINE_BOUND_RESOURCE_SCOPE)));
    assert!(metadata["audiences_supported"]
        .as_array()
        .is_some_and(|values| {
            values
                .iter()
                .any(|value| value == MACHINE_BOUND_RESOURCE_AUDIENCE)
        }));

    let public_discovery = reqwest::get(format!(
        "http://{public_addr}/.well-known/openid-configuration"
    ))
    .await
    .expect("public OIDC Discovery request must complete");
    assert_eq!(public_discovery.status(), reqwest::StatusCode::OK);
    let public_metadata = public_discovery
        .json::<Value>()
        .await
        .expect("public Discovery must decode");
    assert_eq!(
        public_metadata["token_endpoint_auth_methods_supported"],
        json!(["client_secret_basic", "client_secret_post"])
    );
    assert!(!public_metadata["token_endpoint_auth_methods_supported"]
        .as_array()
        .expect("public auth methods must be an array")
        .iter()
        .any(|method| method == "tls_client_auth"));

    let form = format!(
        "grant_type=client_credentials&client_id={service_id}&scope={MACHINE_BOUND_RESOURCE_SCOPE}&audience={MACHINE_BOUND_RESOURCE_AUDIENCE}"
    );
    let issued = oauth_form(machine_addr, &ca, Some(&client), Some(&client_key), &form)
        .await
        .expect("valid OAuth form must complete");
    assert!(issued.starts_with("HTTP/1.1 200"), "issued: {issued}");
    let token = response_json(&issued)["access_token"]
        .as_str()
        .expect("OAuth response must contain access_token")
        .to_owned();
    assert_eq!(
        jwt_payload(&token)["cnf"]["x5t#S256"]
            .as_str()
            .map(str::len),
        Some(43)
    );
    let valid_resource = resource_request(machine_addr, &ca, &client, &client_key, &token)
        .await
        .expect("Token A resource request must complete");
    assert!(valid_resource.starts_with("HTTP/1.1 200"));
    let issued_b = oauth_form(
        machine_addr,
        &ca,
        Some(&client_b),
        Some(&client_b_key),
        &form,
    )
    .await
    .expect("second valid OAuth form must complete");
    assert!(issued_b.starts_with("HTTP/1.1 200"));
    let token_b = response_json(&issued_b)["access_token"]
        .as_str()
        .expect("Token B response must contain access_token")
        .to_owned();
    assert!(
        resource_request(machine_addr, &ca, &client_b, &client_b_key, &token_b)
            .await
            .expect("Token B resource request must complete")
            .starts_with("HTTP/1.1 200")
    );
    let token_a_on_b = resource_request(machine_addr, &ca, &client_b, &client_b_key, &token)
        .await
        .expect("Token A on B request must complete");
    assert!(token_a_on_b.starts_with("HTTP/1.1 401") || token_a_on_b.starts_with("HTTP/1.1 403"));
    let token_b_on_a = resource_request(machine_addr, &ca, &client, &client_key, &token_b)
        .await
        .expect("Token B on A request must complete");
    assert!(token_b_on_a.starts_with("HTTP/1.1 401") || token_b_on_a.starts_with("HTTP/1.1 403"));

    let introspection_form = format!(
        "grant_type=client_credentials&client_id={service_id}&scope=read&audience={MACHINE_BOUND_RESOURCE_AUDIENCE}"
    );
    let introspection_issued = oauth_form(
        machine_addr,
        &ca,
        Some(&client),
        Some(&client_key),
        &introspection_form,
    )
    .await
    .expect("introspection caller token request must complete");
    assert!(introspection_issued.starts_with("HTTP/1.1 200"));
    let introspection_token = response_json(&introspection_issued)["access_token"]
        .as_str()
        .expect("introspection caller token must exist")
        .to_owned();
    let public_client = reqwest::Client::new();
    let active_introspection = public_client
        .post(format!("http://{public_addr}/v1/service/introspect"))
        .bearer_auth(&introspection_token)
        .json(&json!({"token": token.as_str()}))
        .send()
        .await
        .expect("active introspection request must complete");
    assert_eq!(active_introspection.status(), reqwest::StatusCode::OK);
    let active_body = active_introspection
        .json::<Value>()
        .await
        .expect("active introspection response must decode");
    assert_eq!(active_body["active"], true);
    assert_eq!(
        active_body["cnf"]["x5t#S256"].as_str().map(str::len),
        Some(43)
    );

    let target_exp = jwt_payload(&token)["exp"]
        .as_i64()
        .expect("target token must contain exp");
    db::blacklist_token(&pool, &token, Some("acceptance"), target_exp)
        .await
        .expect("target token blacklist must succeed");
    let inactive_introspection = public_client
        .post(format!("http://{public_addr}/v1/service/introspect"))
        .bearer_auth(&introspection_token)
        .json(&json!({"token": token.as_str()}))
        .send()
        .await
        .expect("inactive introspection request must complete");
    assert_eq!(inactive_introspection.status(), reqwest::StatusCode::OK);
    assert_eq!(
        inactive_introspection
            .json::<Value>()
            .await
            .expect("inactive introspection response must decode")["active"],
        false
    );
    let blacklisted_resource = resource_request(machine_addr, &ca, &client, &client_key, &token)
        .await
        .expect("blacklisted resource request must complete");
    assert!(
        blacklisted_resource.starts_with("HTTP/1.1 401")
            || blacklisted_resource.starts_with("HTTP/1.1 403")
    );

    let secret_auth = oauth_form(
        machine_addr,
        &ca,
        Some(&client),
        Some(&client_key),
        &format!("{form}&client_secret={secret}"),
    )
    .await
    .expect("client_secret form must return a protocol error");
    assert!(!secret_auth.starts_with("HTTP/1.1 200"));
    let wrong_cert = oauth_form(
        machine_addr,
        &ca,
        Some(&wrong_client),
        Some(&wrong_client_key),
        &form,
    )
    .await
    .expect("wrong certificate form must complete");
    assert!(wrong_cert.starts_with("HTTP/1.1 401") || wrong_cert.starts_with("HTTP/1.1 403"));
    let wrong_scope = oauth_form(
        machine_addr,
        &ca,
        Some(&client),
        Some(&client_key),
        &form.replace(MACHINE_BOUND_RESOURCE_SCOPE, "machine.oauth.invalid"),
    )
    .await
    .expect("wrong scope form must complete");
    assert!(wrong_scope.starts_with("HTTP/1.1 403"));
    let wrong_audience = oauth_form(
        machine_addr,
        &ca,
        Some(&client),
        Some(&client_key),
        &form.replace(MACHINE_BOUND_RESOURCE_AUDIENCE, "wrong-audience"),
    )
    .await
    .expect("wrong audience form must complete");
    assert!(wrong_audience.starts_with("HTTP/1.1 403"));
    assert!(oauth_form(machine_addr, &ca, None, None, &form)
        .await
        .is_err());

    db::revoke_machine_certificate_binding(&pool, &binding_a, Some("acceptance"))
        .await
        .expect("binding revoke must succeed");
    let revoked_token_a = resource_request(machine_addr, &ca, &client, &client_key, &token)
        .await
        .expect("revoked Token A resource request must complete");
    assert!(
        revoked_token_a.starts_with("HTTP/1.1 401") || revoked_token_a.starts_with("HTTP/1.1 403")
    );
    let retained_token_b = resource_request(machine_addr, &ca, &client_b, &client_b_key, &token_b)
        .await
        .expect("retained Token B resource request must complete");
    assert!(retained_token_b.starts_with("HTTP/1.1 200"));
    let revoked_discovery = machine_http(
        machine_addr,
        &ca,
        Some(&client),
        Some(&client_key),
        MachineHttpRequest::new("GET", "/.well-known/oauth-authorization-server", None, None),
    )
    .await
    .expect("revoked Discovery request must complete");
    assert!(
        revoked_discovery.starts_with("HTTP/1.1 401")
            || revoked_discovery.starts_with("HTTP/1.1 403")
    );

    db::revoke_machine_certificate_binding(&pool, &binding_b, Some("cleanup"))
        .await
        .expect("binding B cleanup revoke must succeed");

    public_task.abort();
    machine_task.abort();
    let _ = public_task.await;
    let _ = machine_task.await;
}
