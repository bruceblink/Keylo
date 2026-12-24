//! Real instant-acme finalize, independent OpenSSL signing and certificate retrieval.

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use instant_acme::{Account, Order, OrderStatus};
use jsonwebtoken::{jws, Algorithm, EncodingKey, Header};
use keylo::db;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, ExitStatus, Stdio},
    time::Duration,
};
use uuid::Uuid;

use super::{order_support, test_ca::TestCa};
#[path = "private_acme_client_certificate_verification.rs"]
mod client_certificate_verification;
#[path = "private_acme_csr_test_support.rs"]
mod csr_test_support;
#[path = "private_acme_persisted_delivery_acceptance.rs"]
mod persisted_delivery_acceptance;
use client_certificate_verification::{
    verify_client_certificate, verify_client_certificate_for_names,
};

pub(super) fn create_client_csr(test_root: &Path, dns_name: &str) -> Result<(Vec<u8>, PathBuf)> {
    csr_test_support::create_client_csr(test_root, dns_name)
}

pub(super) fn verify_certificate_for_client(
    test_root: &Path,
    chain_pem: &str,
    client_key: &Path,
    dns_name: &str,
) -> Result<()> {
    verify_client_certificate(test_root, chain_pem, client_key, dns_name)
}

pub(crate) struct IssuedCertificateEvidence {
    pub(crate) order_id: String,
    pub(crate) certificate_pem: String,
    pub(crate) certificate_sha256: String,
    pub(crate) public_key_sha256: String,
    pub(crate) serial_number: String,
    pub(crate) client_key: PathBuf,
}

pub(crate) struct RealIssuanceContext<'a> {
    pub(crate) admin_pool: &'a PgPool,
    pub(crate) runtime_pool: &'a PgPool,
    pub(crate) setup: &'a order_support::DomainSetup,
    pub(crate) client: &'a reqwest::Client,
    pub(crate) new_nonce_url: &'a str,
    pub(crate) account: &'a Account,
    pub(crate) encoding_key: &'a EncodingKey,
    pub(crate) order: &'a mut Order,
    pub(crate) dns_name: &'a str,
    pub(crate) test_root: &'a Path,
    pub(crate) signing_ca: &'a TestCa,
}

pub(super) struct SignerProcessConfig<'a> {
    pub(super) socket_path: &'a Path,
    pub(super) policy_json: &'a str,
    pub(super) issuer_provider_id: &'a str,
    pub(super) root_sha256: &'a str,
    pub(super) signing_ca: &'a TestCa,
    pub(super) issuer_certificate: &'a Path,
    pub(super) issuer_key: &'a Path,
    pub(super) issue_response_delay_ms: u64,
}

pub(crate) async fn run(context: RealIssuanceContext<'_>) -> Result<IssuedCertificateEvidence> {
    let dns_names = [context.dns_name.to_owned()];
    run_with_names(context, &dns_names, 11_000, true).await
}

pub(crate) async fn run_for_names(
    context: RealIssuanceContext<'_>,
    dns_names: &[String],
) -> Result<IssuedCertificateEvidence> {
    run_with_names(context, dns_names, 0, false).await
}

async fn run_with_names(
    context: RealIssuanceContext<'_>,
    dns_names: &[String],
    issue_response_delay_ms: u64,
    expect_lost_ack_recovery: bool,
) -> Result<IssuedCertificateEvidence> {
    ensure!(!dns_names.is_empty(), "ACME certificate name set is empty");
    let RealIssuanceContext {
        admin_pool,
        runtime_pool,
        setup,
        client,
        new_nonce_url,
        account,
        encoding_key,
        order,
        dns_name: _,
        test_root,
        signing_ca,
    } = context;
    let prepared =
        prepare_issuance(runtime_pool, setup, account, order, test_root, dns_names).await?;
    let delivery = deliver_certificate(CertificateDeliveryContext {
        client,
        new_nonce_url,
        account,
        encoding_key,
        order,
        test_root,
        signing_ca,
        prepared: &prepared,
        dns_names,
        issue_response_delay_ms,
        expect_lost_ack_recovery,
    })
    .await?;
    persisted_delivery_acceptance::verify(persisted_delivery_acceptance::ReplayDeliveryContext {
        admin_pool,
        client,
        new_nonce_url,
        account,
        key: encoding_key,
        order,
        certificate_url: &delivery.certificate_url,
        certificate_pem: &delivery.certificate_pem,
        csr_der: &prepared.csr_der,
        setup,
        account_id: &prepared.account_id,
        root_sha256: &delivery.root_sha256,
    })
    .await?;
    let certificate = db::get_private_acme_certificate(
        admin_pool,
        &setup.trust_domain_id,
        &prepared.account_id,
        &prepared.order_id,
    )
    .await?
    .context("issued ACME certificate was not persisted")?;
    Ok(IssuedCertificateEvidence {
        order_id: prepared.order_id,
        certificate_pem: delivery.certificate_pem,
        certificate_sha256: certificate.certificate_sha256,
        public_key_sha256: certificate.public_key_sha256,
        serial_number: certificate.serial_number,
        client_key: prepared.client_key,
    })
}

struct PreparedIssuance {
    order_id: String,
    account_id: String,
    issuer_provider_id: String,
    csr_der: Vec<u8>,
    client_key: PathBuf,
    policy_json: String,
}

struct DeliveredCertificate {
    certificate_url: String,
    certificate_pem: String,
    root_sha256: String,
}

struct CertificateDeliveryContext<'a> {
    client: &'a reqwest::Client,
    new_nonce_url: &'a str,
    account: &'a Account,
    encoding_key: &'a EncodingKey,
    order: &'a mut Order,
    test_root: &'a Path,
    signing_ca: &'a TestCa,
    prepared: &'a PreparedIssuance,
    dns_names: &'a [String],
    issue_response_delay_ms: u64,
    expect_lost_ack_recovery: bool,
}

async fn prepare_issuance(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    order: &Order,
    test_root: &Path,
    dns_names: &[String],
) -> Result<PreparedIssuance> {
    let order_id = order
        .url()
        .rsplit('/')
        .next()
        .context("order URL has no ID")?;
    let account_id = account
        .id()
        .rsplit('/')
        .next()
        .context("account URL has no ID")?;
    let (csr_der, client_key) =
        csr_test_support::create_client_csr_for_names(test_root, dns_names)?;
    let verified_csr = keylo::private_acme_finalize::verify_acme_finalize_csr(&csr_der)?;
    keylo::db::private_acme_finalize::record_private_acme_finalize_request(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        order_id,
        &verified_csr,
    )
    .await?;
    let policy = keylo::db::private_acme_finalize::prepare_private_acme_signer_policy(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        order_id,
        &verified_csr,
    )
    .await?;
    Ok(PreparedIssuance {
        order_id: order_id.to_owned(),
        account_id: account_id.to_owned(),
        issuer_provider_id: setup.issuer_provider_id.clone(),
        csr_der,
        client_key,
        policy_json: policy.to_config_json()?,
    })
}

async fn deliver_certificate(
    context: CertificateDeliveryContext<'_>,
) -> Result<DeliveredCertificate> {
    let CertificateDeliveryContext {
        client,
        new_nonce_url,
        account,
        encoding_key,
        order,
        test_root,
        signing_ca,
        prepared,
        dns_names,
        issue_response_delay_ms,
        expect_lost_ack_recovery,
    } = context;
    let socket_path = signing_ca.socket_path().clone();
    let (_, _, issuer_certificate, issuer_key) = signing_ca.issuer_provider_files();
    let root_sha256 = signing_ca.root_sha256()?;
    let signer_process = start_signer_process(SignerProcessConfig {
        socket_path: &socket_path,
        policy_json: &prepared.policy_json,
        issuer_provider_id: &prepared.issuer_provider_id,
        root_sha256: &root_sha256,
        signing_ca,
        issuer_certificate: &issuer_certificate,
        issuer_key: &issuer_key,
        issue_response_delay_ms,
    })
    .await?;
    verify_wrong_csr_rejected(
        client,
        new_nonce_url,
        account,
        encoding_key,
        &order.state().finalize,
        test_root,
    )
    .await?;
    order.finalize_csr(&prepared.csr_der).await?;
    ensure!(order.state().status == OrderStatus::Valid);
    let certificate_url = order
        .state()
        .certificate
        .clone()
        .context("valid ACME order omitted certificate URL")?;
    let certificate_pem = order
        .certificate()
        .await?
        .context("valid ACME order did not return a certificate")?;
    ensure!(certificate_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    ensure!(!certificate_pem.contains("PRIVATE KEY"));
    verify_client_certificate_for_names(
        &signing_ca.path("root.pem"),
        &certificate_pem,
        &prepared.client_key,
        dns_names,
    )?;
    verify_signer_exit(
        signer_process,
        &socket_path,
        signing_ca,
        expect_lost_ack_recovery,
    )
    .await?;
    Ok(DeliveredCertificate {
        certificate_url,
        certificate_pem,
        root_sha256,
    })
}

async fn verify_signer_exit(
    signer_process: RunningSignerProcess,
    socket_path: &Path,
    signing_ca: &TestCa,
    expect_lost_ack_recovery: bool,
) -> Result<()> {
    ensure!(
        signer_process.wait().await?.success(),
        "independent OpenSSL signer process failed"
    );
    ensure!(
        !socket_path.exists(),
        "signer process left its socket behind"
    );
    let metrics: Value = serde_json::from_slice(&fs::read(
        signing_ca.path("private-artifacts/process-metrics.json"),
    )?)?;
    ensure!(
        metrics["issue_calls"] == 1,
        "OpenSSL signer must issue once"
    );
    if expect_lost_ack_recovery {
        ensure!(
            metrics["result_queries"] == 1 && metrics["artifact_queries"] == 1,
            "lost signer acknowledgment must recover without reissuing"
        );
        println!(
            "D3-C lost acknowledgment recovery passed with one issue, one receipt query, and one artifact read."
        );
    }
    Ok(())
}

pub(super) async fn start_signer_process(
    config: SignerProcessConfig<'_>,
) -> Result<RunningSignerProcess> {
    let SignerProcessConfig {
        socket_path,
        policy_json,
        issuer_provider_id,
        root_sha256,
        signing_ca,
        issuer_certificate,
        issuer_key,
        issue_response_delay_ms,
    } = config;
    let (root_der, issuer_der, _, _) = signing_ca.issuer_provider_files();
    let child =
        std::process::Command::new(env!("CARGO_BIN_EXE_private_acme_openssl_signer_process"))
            .arg(socket_path)
            .arg(policy_json)
            .arg(unsafe { libc::geteuid() }.to_string())
            .arg(issuer_provider_id)
            .arg(root_sha256)
            .arg(root_der)
            .arg(issuer_der)
            .arg(issuer_certificate)
            .arg(issuer_key)
            .arg(signing_ca.path("private-artifacts"))
            .arg(issue_response_delay_ms.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
    let mut child = RunningSignerProcess { child: Some(child) };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !socket_path.exists() {
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("signer process exited before binding its socket with {status}");
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("signer process did not bind its socket");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(child)
}

pub(super) struct RunningSignerProcess {
    child: Option<Child>,
}

impl RunningSignerProcess {
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child
            .as_mut()
            .expect("running signer process is present")
            .try_wait()
    }

    pub(super) async fn wait(mut self) -> Result<ExitStatus> {
        let mut child = self
            .child
            .take()
            .expect("running signer process is present");
        Ok(tokio::task::spawn_blocking(move || child.wait()).await??)
    }
}

impl Drop for RunningSignerProcess {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn verify_wrong_csr_rejected(
    client: &reqwest::Client,
    new_nonce_url: &str,
    account: &Account,
    key: &EncodingKey,
    finalize_url: &str,
    test_root: &Path,
) -> Result<()> {
    let wrong_name = format!("wrong-{}.test", Uuid::new_v4().simple());
    let (wrong_csr, _) = csr_test_support::create_client_csr(test_root, &wrong_name)?;
    let nonce = fetch_nonce(client, new_nonce_url).await?;
    let request = signed_payload(
        key,
        account.id(),
        &nonce,
        finalize_url,
        &json!({"csr": URL_SAFE_NO_PAD.encode(wrong_csr)}),
    )?;
    let response = post_jws(client, finalize_url, request).await?;
    ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:badCSR");
    Ok(())
}

async fn verify_order_replay_response(
    response: reqwest::Response,
    certificate_url: &str,
) -> Result<()> {
    ensure!(response.status() == reqwest::StatusCode::OK);
    let body = response.bytes().await?;
    ensure!(!body.windows(10).any(|window| window == b"PRIVATE KEY"));
    ensure!(!body
        .windows(26)
        .any(|window| window == b"BEGIN CERTIFICATE-----"));
    let value: Value = serde_json::from_slice(&body)?;
    ensure!(value["status"] == "valid");
    ensure!(value["certificate"] == certificate_url);
    Ok(())
}

async fn verify_certificate_response(
    response: reqwest::Response,
    expected_pem: &str,
) -> Result<()> {
    ensure!(response.status() == reqwest::StatusCode::OK);
    ensure!(
        response.headers()[reqwest::header::CONTENT_TYPE] == "application/pem-certificate-chain"
    );
    ensure!(response.bytes().await?.as_ref() == expected_pem.as_bytes());
    Ok(())
}

fn signed_payload(
    key: &EncodingKey,
    kid: &str,
    nonce: &str,
    url: &str,
    payload: &Value,
) -> Result<Vec<u8>> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    header.nonce = Some(nonce.to_owned());
    header.url = Some(url.to_owned());
    Ok(serde_json::to_vec(&jws::encode(
        &header,
        Some(payload),
        key,
    )?)?)
}

fn signed_post_as_get(key: &EncodingKey, kid: &str, nonce: &str, url: &str) -> Result<Vec<u8>> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    header.nonce = Some(nonce.to_owned());
    header.url = Some(url.to_owned());
    Ok(serde_json::to_vec(&jws::encode(
        &header,
        None::<&Value>,
        key,
    )?)?)
}

async fn fetch_nonce(client: &reqwest::Client, url: &str) -> Result<String> {
    let response = client.head(url).send().await?;
    ensure!(response.status() == reqwest::StatusCode::OK);
    Ok(response
        .headers()
        .get("replay-nonce")
        .context("newNonce response omitted Replay-Nonce")?
        .to_str()?
        .to_owned())
}

async fn post_jws(client: &reqwest::Client, url: &str, body: Vec<u8>) -> Result<reqwest::Response> {
    Ok(client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
        .body(body)
        .send()
        .await?)
}
