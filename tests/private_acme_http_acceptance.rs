//! Real TLS and PostgreSQL wire acceptance for the private ACME account stage.
//!
//! This test mounts the protocol routes on an isolated TLS listener. A separate
//! process test checks the normal binary startup and default-off boundary.

#[path = "support/private_acme_dns_proof.rs"]
mod dns_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/private_acme_staged_http_cases.rs"]
mod staged_cases;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Context, Result};
use axum::{middleware, Router};
use jsonwebtoken::{jws, Algorithm, EncodingKey, Header};
use keylo::{
    config::Config,
    db,
    middleware::http_log::request_response_logging_middleware,
    models::CreateTrustDomainParams,
    private_acme::PrivateAcmeServiceConfig,
    routes::private_acme::private_acme_routes,
    state::AppState,
    tls::{TlsConfig, TlsListener, TlsRemoteAddr, TlsSettings},
};
use serde_json::{json, Value};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::task::JoinHandle;
use uuid::Uuid;

const TEST_TIMEOUT: Duration = Duration::from_secs(60);

struct TempDirectory {
    path: PathBuf,
}

impl TempDirectory {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "keylo-private-acme-http-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn generate_tls_material(&self) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let certificate = self.path("server.crt.pem");
        let private_key = self.path("server.key.pem");
        let root_certificate = self.path("test-root.crt.pem");
        let root_private_key = self.path("test-root.key.pem");
        let request = self.path("server.csr.pem");
        let extensions = self.path("server.ext");
        run_openssl([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=Keylo private ACME test root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path_arg(&root_private_key)?,
            "-out",
            path_arg(&root_certificate)?,
        ])?;
        run_openssl([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            path_arg(&private_key)?,
            "-out",
            path_arg(&request)?,
        ])?;
        fs::write(
            &extensions,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
        )?;
        run_openssl([
            "x509",
            "-req",
            "-in",
            path_arg(&request)?,
            "-CA",
            path_arg(&root_certificate)?,
            "-CAkey",
            path_arg(&root_private_key)?,
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            path_arg(&extensions)?,
            "-out",
            path_arg(&certificate)?,
        ])?;
        Ok((certificate, private_key, root_certificate))
    }

    fn generate_account_key(&self, name: &str) -> Result<(EncodingKey, jsonwebtoken::jwk::Jwk)> {
        let private_key = self.path(name);
        run_openssl([
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            path_arg(&private_key)?,
        ])?;
        let pem = fs::read(&private_key)?;
        let encoding_key = EncodingKey::from_ec_pem(&pem)?;
        let public_jwk =
            jsonwebtoken::jwk::Jwk::from_encoding_key(&encoding_key, Algorithm::ES256)?;
        Ok((encoding_key, public_jwk))
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RunningServer {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with scripts/private_acme_http_acceptance.sh"]
async fn private_acme_account_protocol_uses_verified_tls_and_single_use_jws_nonces() -> Result<()> {
    let prefix = "keylo_private_acme_http";
    let (maintenance_url, database_name, _database_url, pool) =
        test_database::fresh_database(prefix).await?;
    let result = tokio::time::timeout(TEST_TIMEOUT, run_http_acceptance(&pool)).await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result.context("private ACME HTTPS acceptance exceeded its deadline")??;
    cleanup?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with scripts/private_acme_http_acceptance.sh"]
async fn private_acme_staged_order_flow_uses_instant_acme_and_dns01() -> Result<()> {
    let prefix = "keylo_private_acme_staged_http";
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database(prefix).await?;
    let result = tokio::time::timeout(
        TEST_TIMEOUT,
        run_staged_http_acceptance(&pool, &database_url),
    )
    .await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result.context("staged private ACME HTTPS acceptance exceeded its deadline")??;
    cleanup?;
    Ok(())
}

async fn run_http_acceptance(admin_pool: &sqlx::PgPool) -> Result<()> {
    db::run_migrations(admin_pool).await?;
    let trust_domain = db::create_trust_domain(
        admin_pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("private-acme-{}.test", Uuid::new_v4().simple()),
        },
    )
    .await?;
    let temp = TempDirectory::new()?;
    let (certificate, private_key, test_root) = temp.generate_tls_material()?;
    let tls = TlsConfig::from_settings(TlsSettings::enabled(&certificate, &private_key))?;
    let listener = TlsListener::bind(
        "127.0.0.1:0".parse()?,
        tls.server_config()
            .context("TLS listener must be enabled")?,
    )
    .await?;
    let address = listener.local_addr()?;
    let directory_url = format!("https://localhost:{}/acme/directory", address.port());
    let service_config = PrivateAcmeServiceConfig::new(&directory_url, &trust_domain.id)?;
    let app_state = AppState::new(Config::default(), Some(Arc::new(admin_pool.clone())))?;
    let app = Router::new()
        .merge(private_acme_routes(service_config))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            request_response_logging_middleware,
        ))
        .with_state(app_state);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<TlsRemoteAddr>(),
        )
        .await;
    });
    let server = RunningServer {
        address,
        task: server_task,
    };
    println!(
        "Private ACME HTTPS listener port: {}.",
        server.address.port()
    );
    let client = trusted_client(&test_root)?;
    let untrusted_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()?;
    ensure!(
        untrusted_client.get(&directory_url).send().await.is_err(),
        "the synthetic TLS certificate must fail without its configured test root"
    );

    let wrong_host_response = client
        .get(&directory_url)
        .header(
            reqwest::header::HOST,
            format!("other.localhost:{}", server.address.port()),
        )
        .send()
        .await?;
    ensure!(wrong_host_response.status() == reqwest::StatusCode::UNAUTHORIZED);

    let directory_response = client.get(&directory_url).send().await?;
    ensure!(directory_response.status() == reqwest::StatusCode::OK);
    let directory: Value = directory_response.json().await?;
    ensure!(
        directory.get("newOrder").is_none(),
        "the account-stage directory must not advertise newOrder"
    );
    ensure!(directory["meta"]["keyloPhase"] == "account-nonce-only");
    let new_nonce_url = directory["newNonce"]
        .as_str()
        .context("directory newNonce URL is missing")?;
    let new_account_url = directory["newAccount"]
        .as_str()
        .context("directory newAccount URL is missing")?;
    ensure!(new_nonce_url == format!("https://localhost:{}/acme/new-nonce", server.address.port()));
    ensure!(
        new_account_url
            == format!(
                "https://localhost:{}/acme/new-account",
                server.address.port()
            )
    );

    let get_nonce = client.get(new_nonce_url).send().await?;
    ensure!(get_nonce.status() == reqwest::StatusCode::NO_CONTENT);
    ensure!(get_nonce.bytes().await?.is_empty());
    let head_nonce = fetch_nonce(&client, new_nonce_url).await?;
    ensure!(!head_nonce.is_empty(), "HEAD must return a replay nonce");

    let (account_key, account_jwk) = temp.generate_account_key("account-1.key.pem")?;
    let (missing_key, missing_jwk) = temp.generate_account_key("missing.key.pem")?;
    let missing_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let lookup_only = signed_jws(
        &missing_key,
        Some(&missing_jwk),
        None,
        &missing_nonce,
        new_account_url,
        &json!({"onlyReturnExisting": true, "contact": ["tel:+10000000000"]}),
    )?;
    let missing_response = post_jws(&client, new_account_url, lookup_only).await?;
    ensure!(missing_response.status() == reqwest::StatusCode::BAD_REQUEST);
    let missing_problem: Value = missing_response.json().await?;
    ensure!(
        missing_problem["type"] == "urn:ietf:params:acme:error:accountDoesNotExist",
        "unexpected onlyReturnExisting problem type: {}",
        missing_problem["type"]
    );

    let nonce = fetch_nonce(&client, new_nonce_url).await?;
    let first_request = signed_jws(
        &account_key,
        Some(&account_jwk),
        None,
        &nonce,
        new_account_url,
        &json!({
            "contact": ["mailto:first@example.test"],
            "termsOfServiceAgreed": true
        }),
    )?;
    let first_response = post_jws(&client, new_account_url, first_request.clone()).await?;
    ensure!(first_response.status() == reqwest::StatusCode::CREATED);
    let account_url = first_response
        .headers()
        .get(reqwest::header::LOCATION)
        .context("newAccount response Location is missing")?
        .to_str()?
        .to_owned();
    ensure!(first_response.headers().contains_key("replay-nonce"));
    let account: Value = first_response.json().await?;
    ensure!(account["status"] == "valid");
    ensure!(account["contact"][0] == "mailto:first@example.test");
    ensure!(account.get("orders").is_none());

    let duplicate_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let duplicate_request = signed_jws(
        &account_key,
        Some(&account_jwk),
        None,
        &duplicate_nonce,
        new_account_url,
        &json!({"contact": ["mailto:ignored@example.test"]}),
    )?;
    let duplicate_response = post_jws(&client, new_account_url, duplicate_request).await?;
    ensure!(duplicate_response.status() == reqwest::StatusCode::OK);
    ensure!(duplicate_response
        .headers()
        .get(reqwest::header::LOCATION)
        .is_some_and(|value| value == &account_url));
    let duplicate: Value = duplicate_response.json().await?;
    ensure!(duplicate["contact"][0] == "mailto:first@example.test");
    ensure!(duplicate["termsOfServiceAgreed"] == true);

    let lookup_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let existing_only = signed_jws(
        &account_key,
        Some(&account_jwk),
        None,
        &lookup_nonce,
        new_account_url,
        &json!({"onlyReturnExisting": true, "contact": ["tel:+10000000000"]}),
    )?;
    let existing_response = post_jws(&client, new_account_url, existing_only).await?;
    ensure!(existing_response.status() == reqwest::StatusCode::OK);
    ensure!(existing_response
        .headers()
        .get(reqwest::header::LOCATION)
        .is_some_and(|value| value == &account_url));
    let existing: Value = existing_response.json().await?;
    ensure!(existing["contact"][0] == "mailto:first@example.test");

    let mixed_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let mixed_key = signed_jws(
        &account_key,
        Some(&account_jwk),
        Some(&account_url),
        &mixed_nonce,
        new_account_url,
        &json!({}),
    )?;
    let mixed_response = post_jws(&client, new_account_url, mixed_key).await?;
    ensure!(mixed_response.status() == reqwest::StatusCode::BAD_REQUEST);
    let mixed_problem: Value = mixed_response.json().await?;
    ensure!(mixed_problem["type"] == "urn:ietf:params:acme:error:malformed");

    let bad_url_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let bad_url = signed_jws(
        &account_key,
        Some(&account_jwk),
        None,
        &bad_url_nonce,
        &format!("https://localhost:{}/acme/other", server.address.port()),
        &json!({}),
    )?;
    let bad_url_response = post_jws(&client, new_account_url, bad_url).await?;
    ensure!(bad_url_response.status() == reqwest::StatusCode::UNAUTHORIZED);
    let bad_url_problem: Value = bad_url_response.json().await?;
    ensure!(bad_url_problem["type"] == "urn:ietf:params:acme:error:unauthorized");

    let replay_response = post_jws(&client, new_account_url, first_request).await?;
    ensure!(replay_response.status() == reqwest::StatusCode::BAD_REQUEST);
    let replay_nonce = replay_response
        .headers()
        .get("replay-nonce")
        .context("badNonce response must issue a replacement nonce")?;
    ensure!(!replay_nonce.to_str()?.is_empty());
    let replay_problem: Value = replay_response.json().await?;
    ensure!(replay_problem["type"] == "urn:ietf:params:acme:error:badNonce");

    let contact_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let contact_update = signed_jws(
        &account_key,
        None,
        Some(&account_url),
        &contact_nonce,
        &account_url,
        &json!({"contact": ["mailto:updated@example.test"]}),
    )?;
    let contact_response = post_jws(&client, &account_url, contact_update).await?;
    ensure!(contact_response.status() == reqwest::StatusCode::OK);
    let updated: Value = contact_response.json().await?;
    ensure!(updated["contact"][0] == "mailto:updated@example.test");

    let deactivate_nonce = fetch_nonce(&client, new_nonce_url).await?;
    let deactivate = signed_jws(
        &account_key,
        None,
        Some(&account_url),
        &deactivate_nonce,
        &account_url,
        &json!({"status": "deactivated"}),
    )?;
    let deactivated_response = post_jws(&client, &account_url, deactivate).await?;
    ensure!(deactivated_response.status() == reqwest::StatusCode::OK);
    let deactivated: Value = deactivated_response.json().await?;
    ensure!(deactivated["status"] == "deactivated");

    db::disable_trust_domain(admin_pool, &trust_domain.id)
        .await?
        .context("test trust domain should disable")?;
    let disabled_response = client.get(&directory_url).send().await?;
    ensure!(disabled_response.status() == reqwest::StatusCode::NOT_FOUND);
    let disabled_problem: Value = disabled_response.json().await?;
    ensure!(disabled_problem["type"] == "urn:ietf:params:acme:error:accountDoesNotExist");
    Ok(())
}

async fn run_staged_http_acceptance(admin_pool: &sqlx::PgPool, database_url: &str) -> Result<()> {
    db::run_migrations(admin_pool).await?;
    let temp = TempDirectory::new()?;
    let (certificate, private_key, test_root) = temp.generate_tls_material()?;
    staged_cases::run(
        admin_pool,
        database_url,
        &certificate,
        &private_key,
        &test_root,
    )
    .await
}

async fn fetch_nonce(client: &reqwest::Client, url: &str) -> Result<String> {
    let response = client.head(url).send().await?;
    ensure!(response.status() == reqwest::StatusCode::OK);
    ensure!(response
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .is_some_and(|value| value == "no-store"));
    Ok(response
        .headers()
        .get("replay-nonce")
        .context("newNonce response is missing Replay-Nonce")?
        .to_str()?
        .to_owned())
}

fn signed_jws(
    key: &EncodingKey,
    jwk: Option<&jsonwebtoken::jwk::Jwk>,
    kid: Option<&str>,
    nonce: &str,
    url: &str,
    payload: &Value,
) -> Result<Vec<u8>> {
    let mut header = Header::new(Algorithm::ES256);
    header.jwk = jwk.cloned();
    header.kid = kid.map(str::to_owned);
    header.nonce = Some(nonce.to_owned());
    header.url = Some(url.to_owned());
    let signature = jws::encode(&header, Some(payload), key)?;
    Ok(serde_json::to_vec(&signature)?)
}

async fn post_jws(
    client: &reqwest::Client,
    url: &str,
    request: Vec<u8>,
) -> Result<reqwest::Response> {
    Ok(client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
        .body(request)
        .send()
        .await?)
}

fn trusted_client(certificate: &Path) -> Result<reqwest::Client> {
    let certificate = reqwest::Certificate::from_pem(&fs::read(certificate)?)?;
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .add_root_certificate(certificate)
        .build()?)
}

fn run_openssl<const N: usize>(args: [&str; N]) -> Result<()> {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("OpenSSL is required for the synthetic HTTPS test")?;
    ensure!(status.success(), "OpenSSL failed to generate test material");
    Ok(())
}

fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("temporary test path is not UTF-8")
}
