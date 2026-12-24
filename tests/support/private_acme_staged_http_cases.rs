use super::{order_support, RunningServer};
use anyhow::{ensure, Context, Result};
use axum::{
    middleware,
    routing::{get, post},
    Extension, Router,
};
use chrono::{Duration as ChronoDuration, Utc};
use instant_acme::{Account, ChallengeType, Identifier, NewOrder, OrderStatus};
use jsonwebtoken::{jws, Algorithm, EncodingKey, Header};
use keylo::{
    config::Config,
    db,
    handlers::{private_acme, private_acme_order},
    middleware::http_log::request_response_logging_middleware,
    private_acme::{dns01::Dns01Verifier, PrivateAcmeServiceConfig},
    state::AppState,
    tls::{TlsConfig, TlsListener, TlsRemoteAddr, TlsSettings},
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use std::{path::Path, str::FromStr, sync::Arc, time::Duration};
use uuid::Uuid;

use super::dns_support::{LocalDnsService, SilentDnsService};
#[path = "private_acme_staged_http_rejections.rs"]
mod rejection_cases;

const ACME_TEST_TIMEOUT: Duration = Duration::from_secs(45);

pub(super) struct StagedClient<'a> {
    pub(super) client: &'a reqwest::Client,
    pub(super) directory_url: &'a str,
    pub(super) new_nonce_url: &'a str,
    pub(super) new_order_url: &'a str,
    pub(super) account: &'a Account,
    pub(super) encoding_key: &'a EncodingKey,
    pub(super) test_root: &'a Path,
}

pub(crate) async fn run(
    admin_pool: &PgPool,
    database_url: &str,
    certificate: &Path,
    private_key: &Path,
    test_root: &Path,
) -> Result<()> {
    tokio::time::timeout(
        ACME_TEST_TIMEOUT,
        run_isolated_protocol(
            admin_pool,
            database_url,
            certificate,
            private_key,
            test_root,
        ),
    )
    .await
    .context("staged private ACME acceptance exceeded its deadline")??;
    Ok(())
}

async fn run_isolated_protocol(
    admin_pool: &PgPool,
    database_url: &str,
    certificate: &Path,
    private_key: &Path,
    test_root: &Path,
) -> Result<()> {
    let role = format!("keylo_acme_stage_runtime_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = run_with_runtime_role(
        admin_pool,
        database_url,
        &role,
        certificate,
        private_key,
        test_root,
    )
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup
}

async fn run_with_runtime_role(
    admin_pool: &PgPool,
    database_url: &str,
    role: &str,
    certificate: &Path,
    private_key: &Path,
    test_root: &Path,
) -> Result<()> {
    db::grant_runtime_database_permissions(admin_pool, role).await?;
    let options = PgConnectOptions::from_str(database_url)?.options([("role", role)]);
    let runtime_pool = PgPoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    order_support::verify_runtime_role(&runtime_pool).await?;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_id = order_support::create_organization(admin_pool, &suffix).await?;
    let setup = order_support::create_domain_setup(
        admin_pool,
        &runtime_pool,
        &suffix,
        Some(&organization_id),
        131,
    )
    .await?;
    order_support::verify_unscoped_rows_are_hidden(&runtime_pool).await?;
    ensure!(!setup.account_id.is_empty());
    let silent_probe = SilentDnsService::start().await?;
    ensure!(silent_probe.address().ip().is_loopback());
    drop(silent_probe);
    let dns = LocalDnsService::start().await?;
    let resolver_address = dns.address();
    let verifier = Dns01Verifier::new(resolver_address)
        .map_err(|_| anyhow::anyhow!("local DNS verifier address was rejected"))?;
    let (server, directory_url) = start_staged_server(
        &runtime_pool,
        &setup.trust_domain_id,
        certificate,
        private_key,
        verifier,
    )
    .await?;
    println!(
        "Staged private ACME HTTPS listener port: {}.",
        server.address.port()
    );
    exercise_staged_client_flow(
        admin_pool,
        &runtime_pool,
        &setup,
        dns,
        &directory_url,
        test_root,
        &suffix,
    )
    .await?;
    runtime_pool.close().await;
    Ok(())
}

async fn exercise_staged_client_flow(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    dns: LocalDnsService,
    directory_url: &str,
    test_root: &Path,
    suffix: &str,
) -> Result<()> {
    let resolver_address = dns.address();
    let client = super::trusted_client(test_root)?;
    let directory_response = client.get(directory_url).send().await?;
    ensure!(directory_response.status() == StatusCode::OK);
    let directory: Value = directory_response.json().await?;
    let new_nonce_url = directory["newNonce"]
        .as_str()
        .context("newNonce URL missing")?;
    let new_order_url = directory["newOrder"]
        .as_str()
        .context("newOrder URL missing")?;
    ensure!(directory["meta"]["keyloPhase"] == "staged-order-dns-validation");

    let (account, encoding_key) = create_account(directory_url, test_root).await?;
    let account_id = account
        .id()
        .rsplit('/')
        .next()
        .context("instant-acme account URL has no identifier")?
        .to_owned();
    let good_name = format!("good-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        setup,
        &account_id,
        &good_name,
        "approval-staged-good",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;

    let staged_client = StagedClient {
        client: &client,
        directory_url,
        new_nonce_url,
        new_order_url,
        account: &account,
        encoding_key: &encoding_key,
        test_root,
    };
    rejection_cases::verify_rejected_names(&staged_client, &good_name, suffix).await?;
    let (order_url, order_response) = create_and_replay_order(
        &client,
        new_nonce_url,
        new_order_url,
        &account,
        &encoding_key,
        &good_name,
    )
    .await?;
    ensure!(order_response.status() == StatusCode::CREATED);
    let identifiers = [Identifier::Dns(good_name.clone())];
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    ensure!(order.url() == order_url);
    verify_client_order(&mut order, &dns, &good_name).await?;

    rejection_cases::verify_wrong_proof(runtime_pool, setup, &account, &dns, suffix).await?;
    drop(dns);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let dns = LocalDnsService::start_at(resolver_address).await?;
    rejection_cases::verify_cname_is_not_followed(runtime_pool, setup, &account, &dns, suffix)
        .await?;
    rejection_cases::verify_expired_proof(runtime_pool, setup, &account, &dns, suffix).await?;
    rejection_cases::verify_partial_order_retry(runtime_pool, setup, &staged_client, suffix)
        .await?;
    db::disable_trust_domain(admin_pool, &setup.trust_domain_id)
        .await?
        .context("staged ACME test trust domain should disable")?;
    ensure!(account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .is_err());
    Ok(())
}

async fn start_staged_server(
    runtime_pool: &PgPool,
    trust_domain_id: &str,
    certificate: &Path,
    private_key: &Path,
    verifier: Dns01Verifier,
) -> Result<(RunningServer, String)> {
    let tls = TlsConfig::from_settings(TlsSettings::enabled(certificate, private_key))?;
    let listener = TlsListener::bind(
        "127.0.0.1:0".parse()?,
        tls.server_config()
            .context("test TLS listener is disabled")?,
    )
    .await?;
    let address = listener.local_addr()?;
    let directory_url = format!("https://localhost:{}/acme/directory", address.port());
    let service_config = PrivateAcmeServiceConfig::new(&directory_url, trust_domain_id)?;
    let state = AppState::new(Config::default(), Some(Arc::new(runtime_pool.clone())))?;
    let router = Router::new()
        .route("/acme/directory", get(private_acme_order::staged_directory))
        .route(
            "/acme/new-nonce",
            get(private_acme::new_nonce_get).head(private_acme::new_nonce_head),
        )
        .route("/acme/new-account", post(private_acme::new_account))
        .route(
            "/acme/account/{account_id}",
            post(private_acme::update_account),
        )
        .route("/acme/new-order", post(private_acme_order::new_order))
        .route(
            "/acme/order/{order_id}",
            post(private_acme_order::get_order),
        )
        .route(
            "/acme/authorization/{order_id}/{dns_name}",
            post(private_acme_order::get_authorization),
        )
        .route(
            "/acme/challenge/{challenge_id}",
            post(private_acme_order::challenge),
        )
        .layer(Extension(service_config.clone()))
        .layer(Extension(verifier))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_response_logging_middleware,
        ))
        .with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<TlsRemoteAddr>(),
        )
        .await;
    });
    Ok((RunningServer { address, task }, directory_url))
}

async fn create_account(directory_url: &str, test_root: &Path) -> Result<(Account, EncodingKey)> {
    let (key, private_der) = instant_acme::Key::generate_pkcs8()?;
    let encoding_key = EncodingKey::from_ec_der(private_der.secret_pkcs8_der());
    let builder = Account::builder_with_root(test_root)?;
    let (account, _) = builder
        .create_from_key(
            (key, rustls::pki_types::PrivateKeyDer::Pkcs8(private_der)),
            directory_url.to_owned(),
        )
        .await?;
    Ok((account, encoding_key))
}

async fn create_and_replay_order(
    client: &reqwest::Client,
    new_nonce_url: &str,
    new_order_url: &str,
    account: &Account,
    encoding_key: &EncodingKey,
    dns_name: &str,
) -> Result<(String, reqwest::Response)> {
    let nonce = fetch_nonce(client, new_nonce_url).await?;
    let request =
        signed_order_request(encoding_key, account.id(), &nonce, new_order_url, dns_name)?;
    let response = post_jws(client, new_order_url, request.clone()).await?;
    ensure!(response.status() == StatusCode::CREATED);
    let order_url = response
        .headers()
        .get(reqwest::header::LOCATION)
        .context("newOrder response Location missing")?
        .to_str()?
        .to_owned();
    let replay = post_jws(client, new_order_url, request).await?;
    ensure!(replay.status() == StatusCode::BAD_REQUEST);
    let replay_problem: Value = replay.json().await?;
    ensure!(replay_problem["type"] == "urn:ietf:params:acme:error:badNonce");
    Ok((order_url, response))
}

async fn verify_client_order(
    order: &mut instant_acme::Order,
    dns: &LocalDnsService,
    dns_name: &str,
) -> Result<()> {
    {
        let mut authorizations = order.authorizations();
        let mut authorization = authorizations
            .next()
            .await
            .context("newOrder did not return an authorization")??;
        ensure!(authorization.status == instant_acme::AuthorizationStatus::Pending);
        let mut challenge = authorization
            .challenge(ChallengeType::Dns01)
            .context("authorization omitted DNS-01")?;
        let proof = challenge.key_authorization().dns_value();
        dns.add_txt_segments(&format!("_acme-challenge.{dns_name}."), &[proof.as_bytes()])
            .await?;
        challenge.set_ready().await?;
    }
    let order_state = order.refresh().await?;
    ensure!(order_state.status == OrderStatus::Ready);
    let mut authorizations = order.authorizations();
    let authorization = authorizations
        .next()
        .await
        .context("newOrder authorization disappeared")??;
    ensure!(authorization.status == instant_acme::AuthorizationStatus::Valid);
    Ok(())
}

async fn fetch_nonce(client: &reqwest::Client, url: &str) -> Result<String> {
    let response = client.head(url).send().await?;
    ensure!(response.status() == StatusCode::OK);
    Ok(response
        .headers()
        .get("replay-nonce")
        .context("newNonce response omitted Replay-Nonce")?
        .to_str()?
        .to_owned())
}

fn signed_order_request(
    key: &EncodingKey,
    kid: &str,
    nonce: &str,
    url: &str,
    dns_name: &str,
) -> Result<Vec<u8>> {
    let payload = json!({"identifiers": [{"type": "dns", "value": dns_name}]});
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    header.nonce = Some(nonce.to_owned());
    header.url = Some(url.to_owned());
    Ok(serde_json::to_vec(&jws::encode(
        &header,
        Some(&payload),
        key,
    )?)?)
}

async fn post_jws(client: &reqwest::Client, url: &str, body: Vec<u8>) -> Result<reqwest::Response> {
    Ok(client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
        .body(body)
        .send()
        .await?)
}
