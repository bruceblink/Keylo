//! Real TLS account-key revocation and CRL signer failure acceptance for T6.2-C1.

use super::{real_issuance::IssuedCertificateEvidence, test_ca::TestCa};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use instant_acme::{Account, RevocationRequest};
use jsonwebtoken::{jws, Algorithm, EncodingKey, Header};
use keylo::{db, private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer};
use reqwest::{Client, StatusCode};
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};
use x509_parser::prelude::{parse_x509_crl, FromDer};

pub(super) struct RevokeAcceptanceContext<'a> {
    pub(super) admin_pool: &'a PgPool,
    pub(super) client: &'a Client,
    pub(super) directory_url: &'a str,
    pub(super) new_nonce_url: &'a str,
    pub(super) revoke_cert_url: &'a str,
    pub(super) trust_domain_id: &'a str,
    pub(super) account: &'a Account,
    pub(super) encoding_key: &'a EncodingKey,
    pub(super) test_root: &'a Path,
    pub(super) signing_ca: &'a TestCa,
    pub(super) first_certificate: &'a IssuedCertificateEvidence,
}

pub(super) async fn run(context: RevokeAcceptanceContext<'_>) -> Result<()> {
    let certificate_der = leaf_certificate_der(&context.first_certificate.certificate_pem)?;
    verify_signer_failure_rolls_back(&context, &certificate_der).await?;
    verify_wrong_account_is_rejected(&context, &certificate_der).await?;
    verify_wrong_certificate_is_rejected(&context).await?;
    verify_reason_is_rejected(&context, &certificate_der).await?;
    verify_unknown_nonce_is_rejected(&context, &certificate_der).await?;
    verify_malformed_payloads_are_rejected(&context, &certificate_der).await?;
    revoke_with_real_client(&context, &certificate_der).await?;
    verify_duplicate_is_rejected(&context, &certificate_der).await?;
    println!("T6.2-C1 real instant-acme account-key revocation and CRL signer binding passed.");
    Ok(())
}

async fn verify_signer_failure_rolls_back(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        context.encoding_key,
        context.account.id(),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request.clone()).await?;
    ensure!(response.status() == StatusCode::SERVICE_UNAVAILABLE);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:serverInternal");
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        0,
        0,
    )
    .await?;

    let replay = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(replay.status() == StatusCode::BAD_REQUEST);
    let problem: Value = replay.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:badNonce");
    Ok(())
}

async fn verify_wrong_account_is_rejected(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let (wrong_account, wrong_key) =
        super::create_account(context.directory_url, context.test_root).await?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        &wrong_key,
        wrong_account.id(),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::FORBIDDEN);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:unauthorized");
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let invalid_signature = signed_revoke_request(
        &wrong_key,
        context.account.id(),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, invalid_signature).await?;
    ensure!(response.status() == StatusCode::UNAUTHORIZED);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:unauthorized");
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        0,
        0,
    )
    .await
}

async fn verify_wrong_certificate_is_rejected(context: &RevokeAcceptanceContext<'_>) -> Result<()> {
    let test_root_pem = fs::read(context.test_root)?;
    let wrong_certificate = first_certificate_der_from_pem(&test_root_pem)?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        context.encoding_key,
        context.account.id(),
        &nonce,
        context.revoke_cert_url,
        &wrong_certificate,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::FORBIDDEN);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:unauthorized");
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        0,
        0,
    )
    .await
}

async fn verify_reason_is_rejected(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        context.encoding_key,
        context.account.id(),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        true,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::BAD_REQUEST);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:badRevocationReason");
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        0,
        0,
    )
    .await
}

async fn verify_unknown_nonce_is_rejected(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let request = signed_revoke_request(
        context.encoding_key,
        context.account.id(),
        "unknown-c1-replay-nonce",
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::BAD_REQUEST);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:badNonce");
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        0,
        0,
    )
    .await
}

async fn verify_malformed_payloads_are_rejected(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let mut trailing_der = certificate_der.to_vec();
    trailing_der.push(0);
    let padded_der = format!("{}=", URL_SAFE_NO_PAD.encode(certificate_der));
    let payloads = [
        json!({"certificate": URL_SAFE_NO_PAD.encode(b"not a certificate")}),
        json!({"certificate": URL_SAFE_NO_PAD.encode(trailing_der)}),
        json!({"certificate": padded_der}),
    ];
    for payload in payloads {
        let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
        let request = signed_revoke_payload_request(
            context.encoding_key,
            context.account.id(),
            &nonce,
            context.revoke_cert_url,
            &payload,
        )?;
        let response = post_jws(context.client, context.revoke_cert_url, request).await?;
        ensure!(response.status() == StatusCode::BAD_REQUEST);
        let problem: Value = response.json().await?;
        ensure!(problem["type"] == "urn:ietf:params:acme:error:malformed");
    }
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        0,
        0,
    )
    .await
}

async fn revoke_with_real_client(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let config = prepare_crl_signer(context.signing_ca, certificate_der)?;
    let signer = RunningCrlSignerProcess::start(context.signing_ca, &config).await?;
    let certificate = CertificateDer::from(certificate_der.to_vec());
    context
        .account
        .revoke(&RevocationRequest {
            certificate: &certificate,
            reason: None,
        })
        .await?;
    ensure!(signer.wait()?.success(), "CRL signer process failed");
    verify_signed_crl_and_snapshot(context, certificate_der).await?;
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        1,
        1,
    )
    .await
}

async fn verify_duplicate_is_rejected(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        context.encoding_key,
        context.account.id(),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::BAD_REQUEST);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:alreadyRevoked");
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        1,
        1,
    )
    .await
}

async fn verify_signed_crl_and_snapshot(
    context: &RevokeAcceptanceContext<'_>,
    certificate_der: &[u8],
) -> Result<()> {
    let snapshot =
        db::list_certificate_revocation_list_snapshot(context.admin_pool, context.trust_domain_id)
            .await?;
    let (certificate_sha256, serial_number) = parse_certificate_identity(certificate_der)?;
    let entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.serial_number == serial_number)
        .context("CRL snapshot omitted the newly revoked certificate serial")?;
    ensure!(entry.certificate_sha256 == certificate_sha256);
    let der_path = crl_signer_socket_path(context.signing_ca).with_extension("crl.der");
    let crl_der = fs::read(der_path)?;
    let (remaining, crl) = parse_x509_crl(&crl_der).context("signed CRL must parse")?;
    ensure!(remaining.is_empty(), "signed CRL contains trailing bytes");
    ensure!(
        crl.iter_revoked_certificates()
            .any(|entry| entry.raw_serial_as_string() == serial_number),
        "signed CRL omitted the revoked certificate serial"
    );
    let (_, issuer_der, _, _) = context.signing_ca.issuer_provider_files();
    verify_private_ca_crl_artifact_with_issuer(&crl_der, &fs::read(issuer_der)?, &snapshot)?;
    Ok(())
}

async fn verify_revocation_counts(
    pool: &PgPool,
    order_id: &str,
    revocation_count: i64,
    audit_count: i64,
) -> Result<()> {
    let actual_revocations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_certificate_revocations WHERE order_id = $1",
    )
    .bind(order_id)
    .fetch_one(pool)
    .await?;
    let actual_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE event_type = 'private_acme.certificate.revoked' AND detail LIKE $1",
    )
    .bind(format!("%order_id={order_id};%"))
    .fetch_one(pool)
    .await?;
    ensure!(actual_revocations == revocation_count);
    ensure!(actual_audits == audit_count);
    Ok(())
}

async fn fetch_nonce(client: &Client, url: &str) -> Result<String> {
    let response = client.head(url).send().await?;
    ensure!(response.status() == StatusCode::OK);
    Ok(response
        .headers()
        .get("replay-nonce")
        .context("newNonce response omitted Replay-Nonce")?
        .to_str()?
        .to_owned())
}

async fn post_jws(client: &Client, url: &str, body: Vec<u8>) -> Result<reqwest::Response> {
    Ok(client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
        .body(body)
        .send()
        .await?)
}

fn signed_revoke_request(
    key: &EncodingKey,
    kid: &str,
    nonce: &str,
    url: &str,
    certificate_der: &[u8],
    include_reason: bool,
) -> Result<Vec<u8>> {
    let mut payload = json!({
        "certificate": URL_SAFE_NO_PAD.encode(certificate_der)
    });
    if include_reason {
        payload["reason"] = json!(1);
    }
    signed_revoke_payload_request(key, kid, nonce, url, &payload)
}

fn signed_revoke_payload_request(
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
    let signature = jws::encode(&header, Some(&payload), key)?;
    Ok(serde_json::to_vec(&signature)?)
}

fn leaf_certificate_der(pem_chain: &str) -> Result<Vec<u8>> {
    let marker = "-----END CERTIFICATE-----";
    let leaf_pem = pem_chain
        .split_once(marker)
        .map(|(certificate, _)| format!("{certificate}{marker}"))
        .context("certificate chain omitted its leaf PEM")?;
    first_certificate_der_from_pem(leaf_pem.as_bytes())
}

fn first_certificate_der_from_pem(pem: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(pem)?;
    let body = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    Ok(STANDARD.decode(body)?)
}

fn parse_certificate_identity(certificate_der: &[u8]) -> Result<(String, String)> {
    let (remaining, certificate) =
        x509_parser::certificate::X509Certificate::from_der(certificate_der)
            .map_err(|_| anyhow::anyhow!("revocation certificate DER must parse"))?;
    ensure!(remaining.is_empty());
    Ok((
        hex::encode(sha2::Sha256::digest(certificate_der)),
        certificate.tbs_certificate.raw_serial_as_string(),
    ))
}

struct RunningCrlSignerProcess {
    child: Option<Child>,
}

impl RunningCrlSignerProcess {
    async fn start(signing_ca: &TestCa, config: &Path) -> Result<Self> {
        let socket = crl_signer_socket_path(signing_ca);
        let (_, issuer_der, _, issuer_key) = signing_ca.issuer_provider_files();
        let child = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_crl_signer_process"))
            .arg(&socket)
            .arg(config)
            .arg(issuer_key)
            .arg(issuer_der)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?;
        let mut signer = Self { child: Some(child) };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            if let Some(status) = signer.try_wait()? {
                anyhow::bail!("CRL signer exited before binding its socket with {status}");
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("CRL signer did not bind its socket");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(signer)
    }

    fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        Ok(self
            .child
            .as_mut()
            .context("CRL signer process is present")?
            .try_wait()?)
    }

    fn wait(mut self) -> Result<ExitStatus> {
        Ok(self
            .child
            .take()
            .context("CRL signer process is present")?
            .wait()?)
    }
}

impl Drop for RunningCrlSignerProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn crl_signer_socket_path(signing_ca: &TestCa) -> PathBuf {
    signing_ca.socket_path().with_file_name("crl-signer.sock")
}

fn prepare_crl_signer(signing_ca: &TestCa, certificate_der: &[u8]) -> Result<PathBuf> {
    let (remaining, certificate) =
        x509_parser::certificate::X509Certificate::from_der(certificate_der)
            .map_err(|_| anyhow::anyhow!("test CRL certificate must parse"))?;
    ensure!(
        remaining.is_empty(),
        "test CRL certificate must be one DER value"
    );
    let not_after =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_after.timestamp(), 0)
            .context("test CRL certificate expiry must be representable")?
            .format("%y%m%d%H%M%SZ");
    let revoked_at = Utc::now().format("%y%m%d%H%M%SZ");
    let serial = certificate
        .tbs_certificate
        .raw_serial_as_string()
        .replace(':', "")
        .to_ascii_uppercase();
    ensure!(!serial.is_empty(), "test CRL certificate serial must exist");

    let index = signing_ca.path("crl-index.txt");
    let new_certs = signing_ca.path("crl-new-certs");
    fs::create_dir_all(&new_certs)?;
    fs::set_permissions(&new_certs, fs::Permissions::from_mode(0o700))?;
    fs::write(
        &index,
        format!("R\t{not_after}\t{revoked_at}\t{serial}\tunknown\t/CN=Revoked ACME Certificate\n"),
    )?;
    let serial_file = signing_ca.path("crl-serial");
    let crlnumber_file = signing_ca.path("crl-number");
    fs::write(&serial_file, "1000\n")?;
    fs::write(&crlnumber_file, "1000\n")?;
    let (_, _, issuer_certificate, issuer_key) = signing_ca.issuer_provider_files();
    let config = signing_ca.path("crl-openssl.cnf");
    fs::write(
        &config,
        format!(
            "[ca]\ndefault_ca=CA_default\n[CA_default]\ndatabase={}\nnew_certs_dir={}\ncertificate={}\nprivate_key={}\nserial={}\ncrlnumber={}\ndefault_md=sha256\ndefault_crl_days=7\ncrl_extensions=crl_ext\n[crl_ext]\nauthorityKeyIdentifier=keyid:always\n",
            path_arg(&index),
            path_arg(&new_certs),
            path_arg(&issuer_certificate),
            path_arg(&issuer_key),
            path_arg(&serial_file),
            path_arg(&crlnumber_file),
        ),
    )?;
    Ok(config)
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temporary OpenSSL path must be UTF-8")
}
