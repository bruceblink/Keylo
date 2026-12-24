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
use client_certificate_verification::verify_client_certificate;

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
    let RealIssuanceContext {
        admin_pool,
        runtime_pool,
        setup,
        client,
        new_nonce_url,
        account,
        encoding_key,
        order,
        dns_name,
        test_root,
        signing_ca,
    } = context;
    let order_id = order
        .url()
        .rsplit('/')
        .next()
        .context("order URL has no ID")?
        .to_owned();
    let account_id = account
        .id()
        .rsplit('/')
        .next()
        .context("account URL has no ID")?;
    let (csr_der, client_key) = create_client_csr(test_root, dns_name)?;
    let verified_csr = keylo::private_acme_finalize::verify_acme_finalize_csr(&csr_der)?;
    let _admission = keylo::db::private_acme_finalize::record_private_acme_finalize_request(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        &order_id,
        &verified_csr,
    )
    .await?;
    let policy = keylo::db::private_acme_finalize::prepare_private_acme_signer_policy(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        &order_id,
        &verified_csr,
    )
    .await?;
    let socket_path = signing_ca.socket_path().clone();
    let (_root_der, _issuer_der, issuer_certificate, issuer_key) =
        signing_ca.issuer_provider_files();
    let policy_json = policy.to_config_json()?;
    let root_sha256 = signing_ca.root_sha256()?;
    let signer_process = start_signer_process(SignerProcessConfig {
        socket_path: &socket_path,
        policy_json: &policy_json,
        issuer_provider_id: &setup.issuer_provider_id,
        root_sha256: &root_sha256,
        signing_ca,
        issuer_certificate: &issuer_certificate,
        issuer_key: &issuer_key,
        issue_response_delay_ms: 11_000,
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

    order.finalize_csr(&csr_der).await?;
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
    verify_client_certificate(
        &signing_ca.path("root.pem"),
        &certificate_pem,
        &client_key,
        dns_name,
    )?;
    let status = signer_process.wait().await?;
    ensure!(
        status.success(),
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
        metrics["issue_calls"] == 1
            && metrics["result_queries"] == 1
            && metrics["artifact_queries"] == 1,
        "lost signer acknowledgment must recover by one result query without reissuing"
    );
    println!(
        "D3-C lost acknowledgment recovery passed with one issue, one receipt query, and one artifact read."
    );

    verify_replay_and_persisted_delivery(ReplayDeliveryContext {
        admin_pool,
        client,
        new_nonce_url,
        account,
        key: encoding_key,
        order,
        certificate_url: &certificate_url,
        certificate_pem: &certificate_pem,
        csr_der: &csr_der,
        setup,
        account_id,
        root_sha256: &signing_ca.root_sha256()?,
    })
    .await?;
    let certificate =
        db::get_private_acme_certificate(admin_pool, &setup.trust_domain_id, account_id, &order_id)
            .await?
            .context("first issued ACME certificate was not persisted")?;
    Ok(IssuedCertificateEvidence {
        order_id,
        certificate_pem,
        certificate_sha256: certificate.certificate_sha256,
        public_key_sha256: certificate.public_key_sha256,
        serial_number: certificate.serial_number,
        client_key,
    })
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
    let (wrong_csr, _) = create_client_csr(test_root, &wrong_name)?;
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

struct ReplayDeliveryContext<'a> {
    admin_pool: &'a PgPool,
    client: &'a reqwest::Client,
    new_nonce_url: &'a str,
    account: &'a Account,
    key: &'a EncodingKey,
    order: &'a mut Order,
    certificate_url: &'a str,
    certificate_pem: &'a str,
    csr_der: &'a [u8],
    setup: &'a order_support::DomainSetup,
    account_id: &'a str,
    root_sha256: &'a str,
}

async fn verify_replay_and_persisted_delivery(context: ReplayDeliveryContext<'_>) -> Result<()> {
    let ReplayDeliveryContext {
        admin_pool,
        client,
        new_nonce_url,
        account,
        key,
        order,
        certificate_url,
        certificate_pem,
        csr_der,
        setup,
        account_id,
        root_sha256,
    } = context;
    let finalize_url = order.state().finalize.clone();
    let finalize_nonce_a = fetch_nonce(client, new_nonce_url).await?;
    let finalize_nonce_b = fetch_nonce(client, new_nonce_url).await?;
    let certificate_nonce_a = fetch_nonce(client, new_nonce_url).await?;
    let certificate_nonce_b = fetch_nonce(client, new_nonce_url).await?;
    let finalize_request_a = signed_payload(
        key,
        account.id(),
        &finalize_nonce_a,
        &finalize_url,
        &json!({"csr": URL_SAFE_NO_PAD.encode(csr_der)}),
    )?;
    let finalize_request_b = signed_payload(
        key,
        account.id(),
        &finalize_nonce_b,
        &finalize_url,
        &json!({"csr": URL_SAFE_NO_PAD.encode(csr_der)}),
    )?;
    let certificate_request_a =
        signed_post_as_get(key, account.id(), &certificate_nonce_a, certificate_url)?;
    let certificate_request_b =
        signed_post_as_get(key, account.id(), &certificate_nonce_b, certificate_url)?;
    let (finalize_a, finalize_b, certificate_a, certificate_b) = tokio::join!(
        post_jws(client, &finalize_url, finalize_request_a),
        post_jws(client, &finalize_url, finalize_request_b),
        post_jws(client, certificate_url, certificate_request_a),
        post_jws(client, certificate_url, certificate_request_b),
    );
    verify_order_replay_response(finalize_a?, certificate_url).await?;
    verify_order_replay_response(finalize_b?, certificate_url).await?;
    verify_certificate_response(certificate_a?, certificate_pem).await?;
    verify_certificate_response(certificate_b?, certificate_pem).await?;
    ensure!(order.certificate().await?.as_deref() == Some(certificate_pem));

    verify_database_issuance(
        admin_pool,
        setup,
        account_id,
        order.url().rsplit('/').next().unwrap(),
        root_sha256,
        certificate_pem,
        csr_der,
    )
    .await
}

async fn verify_database_issuance(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    account_id: &str,
    order_id: &str,
    root_sha256: &str,
    certificate_pem: &str,
    csr_der: &[u8],
) -> Result<()> {
    let (status, certificate_count, audit_count): (String, i64, i64) = sqlx::query_as(
        "SELECT order_record.status,
                (SELECT count(*) FROM private_acme_certificates WHERE order_id = order_record.id),
                (SELECT count(*) FROM audit_logs
                 WHERE event_type = 'private_acme.certificate.issued'
                   AND detail LIKE $2)
         FROM private_acme_orders AS order_record WHERE order_record.id = $1",
    )
    .bind(order_id)
    .bind(format!("%order_id={order_id};%"))
    .fetch_one(pool)
    .await?;
    ensure!(status == "valid" && certificate_count == 1 && audit_count == 1);
    let certificate =
        db::get_private_acme_certificate(pool, &setup.trust_domain_id, account_id, order_id)
            .await?
            .context("verified ACME certificate was not persisted")?;
    ensure!(certificate.issuer_root_sha256 == root_sha256);
    ensure!(certificate.chain_pem == certificate_pem);
    verify_concurrent_certificate_persistence(
        pool,
        setup,
        account_id,
        order_id,
        &certificate,
        csr_der,
    )
    .await?;
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE event_type = 'private_acme.certificate.issued' AND detail LIKE $1",
    )
    .bind(format!("%order_id={order_id};%"))
    .fetch_one(pool)
    .await?;
    ensure!(
        audit_count == 1,
        "certificate replay added a duplicate audit"
    );
    Ok(())
}

async fn verify_concurrent_certificate_persistence(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    account_id: &str,
    order_id: &str,
    certificate: &keylo::models::PrivateAcmeCertificate,
    csr_der: &[u8],
) -> Result<()> {
    let csr = keylo::private_acme_finalize::verify_acme_finalize_csr(csr_der)?;
    let params = keylo::models::RecordPrivateAcmeCertificateParams {
        trust_domain_id: &setup.trust_domain_id,
        account_id,
        order_id,
        admission_id: &certificate.admission_id,
        attempt: certificate.attempt,
        issuer_provider_id: &certificate.issuer_provider_id,
        request_sha256: &certificate.request_sha256,
        public_key_sha256: &certificate.public_key_sha256,
        policy_sha256: &certificate.policy_sha256,
        issuer_root_sha256: &certificate.issuer_root_sha256,
        certificate_sha256: &certificate.certificate_sha256,
        serial_number: &certificate.serial_number,
        chain_pem: &certificate.chain_pem,
        not_before: certificate.not_before,
        not_after: certificate.not_after,
    };
    let (first, second) = tokio::join!(
        db::record_private_acme_certificate(pool, params, &csr),
        db::record_private_acme_certificate(pool, params, &csr),
    );
    ensure!(first?.admission_id == certificate.admission_id);
    ensure!(second?.admission_id == certificate.admission_id);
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

pub(super) fn create_client_csr(test_root: &Path, dns_name: &str) -> Result<(Vec<u8>, PathBuf)> {
    let directory = test_root.parent().context("TLS root has no directory")?;
    let suffix = Uuid::new_v4().simple().to_string();
    let key_path = directory.join(format!("acme-client-{suffix}.key.pem"));
    let csr_pem = directory.join(format!("acme-client-{suffix}.csr.pem"));
    let csr_der = directory.join(format!("acme-client-{suffix}.csr.der"));
    let san = format!("subjectAltName=critical,DNS:{dns_name}");
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-nodes",
            "-sha384",
            "-subj",
            "/",
            "-addext",
            &san,
            "-keyout",
            path_arg(&key_path)?,
            "-out",
            path_arg(&csr_pem)?,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "OpenSSL CSR generation failed");
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-in",
            path_arg(&csr_pem)?,
            "-outform",
            "DER",
            "-out",
            path_arg(&csr_der)?,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "OpenSSL CSR DER conversion failed");
    Ok((fs::read(csr_der)?, key_path))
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

fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("test CA path is UTF-8")
}
