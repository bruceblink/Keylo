//! HTTP acceptance for the opt-in certificate-bound service token slice.
//!
//! The test is ignored by default. It needs a disposable PostgreSQL 17 database
//! and a local OpenSSL binary. The public service-token route and the isolated
//! machine mTLS route are started on separate loopback listeners.

#[path = "support/certificate_bound_http.rs"]
mod support;

use keylo::{db, startup};
use serde_json::{json, Value};
use support::{
    certificate_sha256, jwt_payload, machine_http, response_json, seed_service, start_servers,
    test_config, CertificateFixture, MachineHttpRequest,
};

#[tokio::test]
#[ignore = "requires local Docker PostgreSQL 17 and OpenSSL"]
async fn certificate_bound_service_token_http_matrix() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must explicitly name PostgreSQL 17");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("PostgreSQL 17 must be reachable");
    db::run_migrations(&pool)
        .await
        .expect("migrations must succeed");
    let (service_id, secret) = seed_service(&pool, false).await;
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (server_certificate, server_key) =
        fixture.leaf("server", &ca, &ca_key, "serverAuth", "DNS:localhost");
    let (client_a, client_a_key) = fixture.leaf(
        "client-a",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/a",
    );
    let (client_b, client_b_key) = fixture.leaf(
        "client-b",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/b",
    );
    assert_eq!(certificate_sha256(&client_a).len(), 64);
    let routers = startup::init_runtime_routers_with_db(test_config(&database_url), &database_url)
        .await
        .expect("runtime routers must initialize");
    let (public_addr, machine_addr, public_task, machine_task) =
        start_servers(routers, &server_certificate, &server_key, &ca).await;
    let request = json!({"service_id": service_id, "service_secret": secret, "audience": keylo::routes::machine_workload::MACHINE_BOUND_RESOURCE_AUDIENCE, "scope": keylo::routes::machine_workload::MACHINE_BOUND_RESOURCE_SCOPE});
    let issued = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new(
            "POST",
            "/v1/machine/service-token",
            None,
            Some(&request.to_string()),
        ),
    )
    .await
    .expect("valid mTLS token request must complete");
    assert!(
        issued.starts_with("HTTP/1.1 200"),
        "issued response: {issued}"
    );
    let bound_token = response_json(&issued)["access_token"]
        .as_str()
        .expect("token response must contain access_token")
        .to_owned();
    let claims = jwt_payload(&bound_token);
    assert_eq!(
        claims["aud"],
        keylo::routes::machine_workload::MACHINE_BOUND_RESOURCE_AUDIENCE
    );
    assert_eq!(claims["cnf"]["x5t#S256"].as_str().map(str::len), Some(43));
    let resource = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new(
            "GET",
            "/v1/machine/bound-resource",
            Some(&bound_token),
            None,
        ),
    )
    .await
    .expect("bound resource request must complete");
    assert!(
        resource.starts_with("HTTP/1.1 200"),
        "resource response: {resource}"
    );

    let public_client = reqwest::Client::new();
    let public = public_client
        .post(format!("http://{public_addr}/v1/service/token"))
        .json(&request)
        .send()
        .await
        .expect("public token request must complete");
    assert_eq!(public.status(), reqwest::StatusCode::OK);
    let public_token = public
        .json::<Value>()
        .await
        .expect("public token JSON must decode")["access_token"]
        .as_str()
        .expect("public token must contain access_token")
        .to_owned();
    assert!(jwt_payload(&public_token).get("cnf").is_none());
    let public_on_machine = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new(
            "GET",
            "/v1/machine/bound-resource",
            Some(&public_token),
            None,
        ),
    )
    .await
    .expect("public token resource request must complete");
    assert!(
        public_on_machine.starts_with("HTTP/1.1 401")
            || public_on_machine.starts_with("HTTP/1.1 403")
    );

    let wrong_audience = json!({"service_id": request["service_id"], "service_secret": request["service_secret"], "audience": "wrong-audience", "scope": keylo::routes::machine_workload::MACHINE_BOUND_RESOURCE_SCOPE});
    let wrong_scope = json!({"service_id": request["service_id"], "service_secret": request["service_secret"], "audience": keylo::routes::machine_workload::MACHINE_BOUND_RESOURCE_AUDIENCE, "scope": "wrong-scope"});
    for invalid in [wrong_audience, wrong_scope] {
        let response = machine_http(
            machine_addr,
            &ca,
            Some(&client_a),
            Some(&client_a_key),
            MachineHttpRequest::new(
                "POST",
                "/v1/machine/service-token",
                None,
                Some(&invalid.to_string()),
            ),
        )
        .await
        .expect("invalid token request must complete");
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "invalid response: {response}"
        );
    }
    let stolen_without_certificate = machine_http(
        machine_addr,
        &ca,
        None,
        None,
        MachineHttpRequest::new(
            "GET",
            "/v1/machine/bound-resource",
            Some(&bound_token),
            None,
        ),
    )
    .await;
    assert!(stolen_without_certificate.is_err());
    let issued_b = machine_http(
        machine_addr,
        &ca,
        Some(&client_b),
        Some(&client_b_key),
        MachineHttpRequest::new(
            "POST",
            "/v1/machine/service-token",
            None,
            Some(&request.to_string()),
        ),
    )
    .await
    .expect("second certificate token request must complete");
    let token_b = response_json(&issued_b)["access_token"]
        .as_str()
        .expect("second token must exist")
        .to_owned();
    let mismatch = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new("GET", "/v1/machine/bound-resource", Some(&token_b), None),
    )
    .await
    .expect("certificate mismatch request must complete");
    assert!(mismatch.starts_with("HTTP/1.1 401") || mismatch.starts_with("HTTP/1.1 403"));
    public_task.abort();
    machine_task.abort();
    let _ = public_task.await;
    let _ = machine_task.await;
}
