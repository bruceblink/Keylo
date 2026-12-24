//! Real TLS ACME revocation checks for T6.2-C1 and T6.2-C2a.

use super::{real_issuance::IssuedCertificateEvidence, test_ca::TestCa};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use instant_acme::{Account, RevocationRequest};
use jsonwebtoken::{jws, Algorithm, EncodingKey, Header};
use keylo::{db, private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer};
use reqwest::{Client, StatusCode};
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::{fs, path::Path};
use x509_parser::prelude::{parse_x509_crl, FromDer};

#[path = "private_acme_crl_signer_test_support.rs"]
mod signer_support;
use signer_support::{
    crl_signer_socket_path, prepare_crl_signer, prepare_crl_signer_from_snapshot,
    RunningCrlSignerProcess,
};

#[path = "private_acme_revoke_cert_key_acceptance.rs"]
mod certificate_key_acceptance;
#[path = "private_acme_revoke_cert_other_account_acceptance.rs"]
mod other_account_acceptance;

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

pub(super) async fn run_certificate_key(
    context: RevokeAcceptanceContext<'_>,
    certificate_key_certificate: &IssuedCertificateEvidence,
) -> Result<()> {
    let certificate_der = leaf_certificate_der(&certificate_key_certificate.certificate_pem)?;
    certificate_key_acceptance::run(&context, certificate_key_certificate, &certificate_der).await
}

pub(super) async fn revoke_with_other_account(
    context: &RevokeAcceptanceContext<'_>,
    requester: &Account,
    requester_key: &EncodingKey,
    certificate: &IssuedCertificateEvidence,
) -> Result<()> {
    other_account_acceptance::revoke(context, requester, requester_key, certificate).await
}

pub(super) async fn reject_other_account(
    context: &RevokeAcceptanceContext<'_>,
    requester: &Account,
    requester_key: &EncodingKey,
    certificate: &IssuedCertificateEvidence,
) -> Result<()> {
    other_account_acceptance::reject(context, requester, requester_key, certificate).await
}

pub(super) fn certificate_der(certificate_pem: &str) -> Result<Vec<u8>> {
    leaf_certificate_der(certificate_pem)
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
    let config = prepare_crl_signer(context.signing_ca, certificate_der, &[])?;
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
    verify_signed_crl_and_snapshot(
        context,
        certificate_der,
        &context.first_certificate.order_id,
    )
    .await?;
    verify_revocation_counts(
        context.admin_pool,
        &context.first_certificate.order_id,
        1,
        1,
    )
    .await?;
    let account_id = context
        .account
        .id()
        .rsplit('/')
        .next()
        .context("account ID missing")?;
    verify_revocation_actor(
        context.admin_pool,
        &context.first_certificate.order_id,
        &format!("private_acme.account:{account_id}"),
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
    order_id: &str,
) -> Result<()> {
    let snapshot =
        db::list_certificate_revocation_list_snapshot(context.admin_pool, context.trust_domain_id)
            .await?;
    let (certificate_sha256, serial_number) = parse_certificate_identity(certificate_der)?;
    let account_id = context
        .account
        .id()
        .rsplit('/')
        .next()
        .context("account ID missing")?;
    let stored_certificate = db::get_private_acme_certificate(
        context.admin_pool,
        context.trust_domain_id,
        account_id,
        order_id,
    )
    .await?
    .context("revocation certificate row is missing")?;
    ensure!(
        stored_certificate.certificate_sha256 == certificate_sha256
            && stored_certificate.serial_number == serial_number
    );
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
    let expected_serials = snapshot
        .entries
        .iter()
        .map(|entry| entry.serial_number.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let actual_serials = crl
        .iter_revoked_certificates()
        .map(|entry| entry.raw_serial_as_string())
        .collect::<std::collections::BTreeSet<_>>();
    ensure!(
        actual_serials == expected_serials,
        "signed CRL serials must exactly match the durable snapshot"
    );
    ensure!(actual_serials.contains(&serial_number));
    for crl_entry in crl.iter_revoked_certificates() {
        let serial = crl_entry.raw_serial_as_string();
        let snapshot_entry = snapshot
            .entries
            .iter()
            .find(|entry| entry.serial_number == serial)
            .context("signed CRL serial has no snapshot entry")?;
        let expected_reason = snapshot_reason_code(&snapshot_entry.reason)?;
        ensure!(crl_entry.extensions().iter().any(|extension| matches!(
            extension.parsed_extension(),
            x509_parser::extensions::ParsedExtension::ReasonCode(reason)
                if *reason == expected_reason
        )));
        let timestamp_delta =
            crl_entry.revocation_date.timestamp() - snapshot_entry.revoked_at.and_utc().timestamp();
        let date_matches = if snapshot_entry.certificate_sha256 == certificate_sha256 {
            timestamp_delta.abs() <= 5
        } else {
            timestamp_delta == 0
        };
        ensure!(
            date_matches,
            "signed CRL date does not match the revocation snapshot"
        );
    }
    let (_, issuer_der, _, _) = context.signing_ca.issuer_provider_files();
    verify_private_ca_crl_artifact_with_issuer(&crl_der, &fs::read(issuer_der)?, &snapshot)?;
    Ok(())
}

fn snapshot_reason_code(reason: &str) -> Result<x509_parser::x509::ReasonCode> {
    match reason {
        "unspecified" => Ok(x509_parser::x509::ReasonCode::Unspecified),
        "keyCompromise" => Ok(x509_parser::x509::ReasonCode::KeyCompromise),
        "cACompromise" => Ok(x509_parser::x509::ReasonCode::CACompromise),
        "affiliationChanged" => Ok(x509_parser::x509::ReasonCode::AffiliationChanged),
        "superseded" => Ok(x509_parser::x509::ReasonCode::Superseded),
        "cessationOfOperation" => Ok(x509_parser::x509::ReasonCode::CessationOfOperation),
        "certificateHold" => Ok(x509_parser::x509::ReasonCode::CertificateHold),
        "privilegeWithdrawn" => Ok(x509_parser::x509::ReasonCode::PrivilegeWithdrawn),
        "aACompromise" => Ok(x509_parser::x509::ReasonCode::AACompromise),
        _ => anyhow::bail!("unsupported CRL snapshot reason"),
    }
}

pub(super) async fn verify_revocation_counts(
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

async fn verify_revocation_actor(
    pool: &PgPool,
    order_id: &str,
    expected_actor: &str,
) -> Result<()> {
    let (actual_actor, detail): (String, String) = sqlx::query_as(
        "SELECT actor, detail FROM audit_logs
         WHERE event_type = 'private_acme.certificate.revoked' AND detail LIKE $1
         LIMIT 1",
    )
    .bind(format!("%order_id={order_id};%"))
    .fetch_one(pool)
    .await?;
    ensure!(actual_actor == expected_actor);
    ensure!(!detail.contains("BEGIN CERTIFICATE"));
    ensure!(!detail.contains("PRIVATE KEY"));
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
