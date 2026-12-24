//! Recheck replay-safe delivery and persistence for an issued ACME certificate.

use super::{
    db, fetch_nonce, order_support, post_jws, signed_payload, signed_post_as_get,
    verify_certificate_response, verify_order_replay_response,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use instant_acme::{Account, Order};
use jsonwebtoken::EncodingKey;
use serde_json::json;
use sqlx::PgPool;

pub(super) struct ReplayDeliveryContext<'a> {
    pub(super) admin_pool: &'a PgPool,
    pub(super) client: &'a reqwest::Client,
    pub(super) new_nonce_url: &'a str,
    pub(super) account: &'a Account,
    pub(super) key: &'a EncodingKey,
    pub(super) order: &'a mut Order,
    pub(super) certificate_url: &'a str,
    pub(super) certificate_pem: &'a str,
    pub(super) csr_der: &'a [u8],
    pub(super) setup: &'a order_support::DomainSetup,
    pub(super) account_id: &'a str,
    pub(super) root_sha256: &'a str,
}

pub(super) async fn verify(context: ReplayDeliveryContext<'_>) -> Result<()> {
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
        order
            .url()
            .rsplit('/')
            .next()
            .context("order URL has no ID")?,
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
