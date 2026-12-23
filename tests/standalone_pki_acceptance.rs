use axum::http::StatusCode;
use axum_test::TestServer;
use keylo::{
    config::{Config, KeyloMode},
    db, startup,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

#[path = "support/test_database.rs"]
mod test_database;

#[cfg(unix)]
#[path = "support/keylo_test_process.rs"]
mod process_support;

fn pki_config(database_url: &str, suffix: &str) -> Config {
    let username = format!("standalone-pki-admin-{suffix}");
    Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        mode: KeyloMode::parse("standalone-pki"),
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some("StandalonePkiAdmin#123".to_owned()),
        mfa_require_for_admins: false,
        ..Config::default()
    }
}

async fn create_organization(pool: &PgPool, suffix: &str) -> String {
    let tenant_id = format!("standalone-pki-tenant-{suffix}");
    let organization_id = format!("standalone-pki-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Standalone PKI acceptance tenant")
    .execute(pool)
    .await
    .expect("acceptance tenant must be created");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Standalone PKI acceptance organization")
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("acceptance organization must be created");
    organization_id
}

async fn human_token(server: &TestServer, suffix: &str) -> String {
    let response = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": format!("standalone-pki-admin-{suffix}"),
            "client_secret": "StandalonePkiAdmin#123"
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("named administrator token must be returned")
        .to_owned()
}

async fn exercise_standalone_pki(database_url: &str, suffix: &str) -> anyhow::Result<()> {
    let config = pki_config(database_url, suffix);
    let routers = startup::init_runtime_routers_with_db(config, database_url).await?;
    let server = TestServer::new(routers.public);
    let pool = db::init_db_pool(database_url).await?;
    let organization_id = create_organization(&pool, suffix).await;

    server.get("/healthz").await.assert_status_ok();
    server.get("/readyz").await.assert_status_ok();
    let mode = server.get("/v1/platform/mode").await;
    mode.assert_status_ok();
    assert_eq!(mode.json::<Value>()["mode"], "standalone-pki");

    let username = format!("standalone-pki-admin-{suffix}");
    let token = human_token(&server, suffix).await;
    let identity = server
        .get("/v1/auth/me")
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    identity.assert_status_ok();
    assert_eq!(identity.json::<Value>()["sub"], format!("user:{username}"));

    let self_profile = server
        .get("/v1/user/profile")
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(
        self_profile.status_code(),
        StatusCode::FORBIDDEN,
        "admin-only human access tokens do not pass the regular user-profile middleware"
    );

    let unauthenticated = server
        .post("/v1/admin/private-ca/trust-domains")
        .json(&json!({
            "organization_id": organization_id,
            "name": format!("unauthenticated-{suffix}.test")
        }))
        .await;
    assert_eq!(unauthenticated.status_code(), StatusCode::UNAUTHORIZED);

    let organization_domain = server
        .post("/v1/admin/private-ca/trust-domains")
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "organization_id": organization_id,
            "name": format!("organization-{suffix}.test")
        }))
        .await;
    organization_domain.assert_status_ok();
    assert_eq!(
        organization_domain.json::<Value>()["organization_id"],
        organization_id
    );

    assert_eq!(
        server.get("/v1/admin/users").await.status_code(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        server
            .get("/v1/admin/private-ca/profiles")
            .await
            .status_code(),
        StatusCode::NOT_FOUND
    );
    let audit_logs = server
        .get("/v1/admin/audit-logs")
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    audit_logs.assert_status_ok();
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database in TEST_DATABASE_URL"]
async fn standalone_pki_requires_postgresql_and_preserves_human_private_ca_scope(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database("standalone_pki").await?;
    pool.close().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let result = exercise_standalone_pki(&database_url, &suffix).await;
    let cleanup =
        test_database::drop_database(&maintenance_url, "standalone_pki", &database_name).await;
    result?;
    cleanup?;
    Ok(())
}

#[cfg(unix)]
async fn assert_real_process_mode(
    config: &process_support::RuntimeConfig,
    client: &reqwest::Client,
    mode: &str,
) {
    let port = process_support::reserve_loopback_port();
    eprintln!("real Keylo {mode} process: 127.0.0.1:{port}");
    let mut process = process_support::KeyloProcess::spawn_for_mode(config, port, mode);
    process.wait_ready(client).await;

    let mode_response = client
        .get(format!("http://127.0.0.1:{port}/v1/platform/mode"))
        .send()
        .await
        .expect("read real-process mode manifest");
    assert_eq!(mode_response.status(), StatusCode::OK);
    let mode_body: Value = mode_response
        .json()
        .await
        .expect("decode real-process mode manifest");
    assert_eq!(mode_body["mode"], mode);

    let private_ca_response = client
        .get(format!(
            "http://127.0.0.1:{port}/v1/admin/private-ca/trust-domains/domain-1"
        ))
        .send()
        .await
        .expect("submit local private CA request");
    assert_eq!(private_ca_response.status(), StatusCode::UNAUTHORIZED);

    if mode == "standalone-pki" {
        assert_real_private_ca_process_flow(config, client, port).await;
        for path in ["/v1/admin/users", "/v1/admin/token", "/v1/oidc/authorize"] {
            let url = format!("http://127.0.0.1:{port}{path}");
            let request = if path == "/v1/admin/token" {
                client.post(url).json(&json!({}))
            } else {
                client.get(url)
            };
            let response = request
                .send()
                .await
                .expect("submit local disabled-route request");
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "Standalone PKI must reject {path} before authentication"
            );
        }
    }

    process.stop();
}

#[cfg(unix)]
async fn assert_real_private_ca_process_flow(
    config: &process_support::RuntimeConfig,
    client: &reqwest::Client,
    port: u16,
) {
    let prefix = &config.run_id;
    let (status, _) = private_ca_process_request(
        client,
        port,
        reqwest::Method::POST,
        "/v1/admin/private-ca/trust-domains",
        None,
        Some(json!({"name": format!("unauthorized-{prefix}.test")})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, login) = private_ca_process_request(
        client,
        port,
        reqwest::Method::POST,
        "/v1/auth/token",
        None,
        Some(json!({
            "client_id": config.username,
            "client_secret": process_support::ADMIN_PASSWORD
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = login["access_token"]
        .as_str()
        .expect("named admin login returns an access token");
    let domain = private_ca_process_json(
        client,
        port,
        reqwest::Method::POST,
        "/v1/admin/private-ca/trust-domains",
        token,
        json!({"name": format!("process-{prefix}.test")}),
    )
    .await;
    let domain_id = domain["id"].as_str().expect("trust domain id").to_owned();
    let stored_domain = private_ca_process_json(
        client,
        port,
        reqwest::Method::GET,
        &format!("/v1/admin/private-ca/trust-domains/{domain_id}"),
        token,
        Value::Null,
    )
    .await;
    assert_eq!(stored_domain["name"], format!("process-{prefix}.test"));

    let profile = private_ca_process_json(
        client,
        port,
        reqwest::Method::POST,
        "/v1/admin/private-ca/profiles",
        token,
        json!({
            "trust_domain_id": domain_id,
            "name": format!("machine-{prefix}"),
            "version": 1,
            "profile_type": "machine"
        }),
    )
    .await;
    let profile_id = profile["id"]
        .as_str()
        .expect("certificate profile id")
        .to_owned();
    let activated_profile = private_ca_process_json(
        client,
        port,
        reqwest::Method::POST,
        &format!("/v1/admin/private-ca/profiles/{profile_id}/activate"),
        token,
        Value::Null,
    )
    .await;
    assert_eq!(activated_profile["status"], "active");
}

#[cfg(unix)]
async fn private_ca_process_json(
    client: &reqwest::Client,
    port: u16,
    method: reqwest::Method,
    path: &str,
    token: &str,
    payload: Value,
) -> Value {
    let (status, body) = private_ca_process_request(
        client,
        port,
        method,
        path,
        Some(token),
        (!payload.is_null()).then_some(payload),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Private CA process request {path} failed with {}",
        body["error"].as_str().unwrap_or("unknown")
    );
    body
}

#[cfg(unix)]
async fn private_ca_process_request(
    client: &reqwest::Client,
    port: u16,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let url = format!("http://127.0.0.1:{port}{path}");
    let mut request = client.request(method, url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(payload) = payload {
        request = request.json(&payload);
    }
    let response = request
        .send()
        .await
        .expect("submit local Private CA request");
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

#[cfg(unix)]
fn start_pki_without_database(
    config: &process_support::RuntimeConfig,
    port: u16,
) -> (std::process::ExitStatus, String) {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut process = Command::new(&config.binary)
        .current_dir(&config.runtime_dir)
        .env_clear()
        .env("PATH", path)
        .env("HOME", &config.runtime_dir)
        .env("ENVIRONMENT", "test")
        .env("KEYLO_MODE", "standalone-pki")
        .env("SERVER_ADDR", "127.0.0.1")
        .env("SERVER_PORT", port.to_string())
        .env("ALLOW_IN_MEMORY_FALLBACK", "true")
        .env("OAUTH_STATE_BACKEND", "local")
        .env("SECURITY_STATE_BACKEND", "local")
        .env("JWT_ISSUER", "standalone-pki-test")
        .env("JWT_KEY_ID", &config.run_id)
        .env(
            "JWT_PRIVATE_KEY_PATH",
            config.runtime_dir.join("jwt-private.pem"),
        )
        .env(
            "JWT_PUBLIC_KEY_PATH",
            config.runtime_dir.join("jwt-public.pem"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the real Keylo binary without DATABASE_URL");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = process.try_wait().expect("check Keylo process state") {
            let output = process
                .wait_with_output()
                .expect("read Keylo startup error output");
            return (status, String::from_utf8_lossy(&output.stderr).into_owned());
        }
        if Instant::now() >= deadline {
            let _ = process.kill();
            let _ = process.wait();
            panic!("Standalone PKI started without DATABASE_URL");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database in TEST_DATABASE_URL"]
async fn real_keylo_process_starts_all_modes_and_standalone_pki_requires_database(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database("standalone_pki_process").await?;
    pool.close().await;
    let result = async {
        let config = process_support::runtime_config_for_local_database(
            database_url.clone(),
            "standalone_pki_process",
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;

        for mode in [
            "standalone-admin",
            "standalone-iam",
            "saas-platform",
            "standalone-pki",
        ] {
            assert_real_process_mode(&config, &client, mode).await;
        }

        let port = process_support::reserve_loopback_port();
        eprintln!("real Keylo standalone-pki missing-DB process port: 127.0.0.1:{port}");
        let (status, output) = start_pki_without_database(&config, port);
        assert!(!status.success());
        assert!(
            output.contains("standalone-pki requires PostgreSQL"),
            "missing-database startup must fail because Standalone PKI requires PostgreSQL"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let cleanup =
        test_database::drop_database(&maintenance_url, "standalone_pki_process", &database_name)
            .await;
    result?;
    cleanup?;
    Ok(())
}
