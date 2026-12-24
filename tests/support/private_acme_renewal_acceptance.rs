//! Verify an ACME same-name update through a second real order.

use super::{order_support, real_issuance, verify_client_order, LocalDnsService, TestCa};
use anyhow::{ensure, Context as AnyhowContext, Result};
use instant_acme::{Account, Identifier, NewOrder, Order, OrderStatus};
use keylo::db;
use sqlx::PgPool;
use std::path::Path;

use real_issuance::IssuedCertificateEvidence;

#[path = "private_acme_revocation_crl_snapshot.rs"]
mod revocation_crl_snapshot;

pub(super) struct Context<'a> {
    pub(super) admin_pool: &'a PgPool,
    pub(super) runtime_pool: &'a PgPool,
    pub(super) setup: &'a order_support::DomainSetup,
    pub(super) account: &'a Account,
    pub(super) previous_order: &'a mut Order,
    pub(super) dns: &'a LocalDnsService,
    pub(super) dns_name: &'a str,
    pub(super) test_root: &'a Path,
    pub(super) signing_ca: &'a TestCa,
    pub(super) first_certificate: &'a IssuedCertificateEvidence,
}

pub(super) async fn run(context: Context<'_>) -> Result<()> {
    let Context {
        admin_pool,
        runtime_pool,
        setup,
        account,
        previous_order,
        dns,
        dns_name,
        test_root,
        signing_ca,
        first_certificate,
    } = context;
    let account_id = account
        .id()
        .rsplit('/')
        .next()
        .context("account ID missing")?;
    let previous_order_id = first_certificate.order_id.as_str();
    let old_pem = previous_order
        .certificate()
        .await?
        .context("previous ACME certificate was not available")?;
    ensure!(old_pem == first_certificate.certificate_pem);
    real_issuance::verify_certificate_for_client(
        &signing_ca.path("root.pem"),
        &old_pem,
        &first_certificate.client_key,
        dns_name,
    )?;

    let identifiers = [Identifier::Dns(dns_name.to_owned())];
    let mut updated_order = account.new_order(&NewOrder::new(&identifiers)).await?;
    let updated_order_id = updated_order
        .url()
        .rsplit('/')
        .next()
        .context("updated order URL has no ID")?
        .to_owned();
    ensure!(updated_order_id != previous_order_id);
    verify_client_order(&mut updated_order, dns, dns_name).await?;

    let (csr_der, client_key) = real_issuance::create_client_csr(test_root, dns_name)?;
    let verified_csr = keylo::private_acme_finalize::verify_acme_finalize_csr(&csr_der)?;
    db::private_acme_finalize::record_private_acme_finalize_request(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        &updated_order_id,
        &verified_csr,
    )
    .await?;
    let policy = db::private_acme_finalize::prepare_private_acme_signer_policy(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        &updated_order_id,
        &verified_csr,
    )
    .await?;
    let socket_path = signing_ca.socket_path().clone();
    let (_, _, issuer_certificate, issuer_key) = signing_ca.issuer_provider_files();
    let policy_json = policy.to_config_json()?;
    let issuer_root_sha256 = signing_ca.root_sha256()?;
    let signer_process = real_issuance::start_signer_process(real_issuance::SignerProcessConfig {
        socket_path: &socket_path,
        policy_json: &policy_json,
        issuer_provider_id: &setup.issuer_provider_id,
        root_sha256: &issuer_root_sha256,
        signing_ca,
        issuer_certificate: &issuer_certificate,
        issuer_key: &issuer_key,
        issue_response_delay_ms: 0,
    })
    .await?;

    updated_order.finalize_csr(&csr_der).await?;
    ensure!(updated_order.state().status == OrderStatus::Valid);
    let updated_pem = updated_order
        .certificate()
        .await?
        .context("updated order did not return a certificate")?;
    ensure!(!updated_pem.contains("PRIVATE KEY"));
    real_issuance::verify_certificate_for_client(
        &signing_ca.path("root.pem"),
        &updated_pem,
        &client_key,
        dns_name,
    )?;
    let signer_status = signer_process.wait().await?;
    ensure!(signer_status.success(), "updated-order CA process failed");
    ensure!(
        !socket_path.exists(),
        "updated-order signer left its socket"
    );
    let signer_metrics: serde_json::Value = serde_json::from_slice(&std::fs::read(
        signing_ca.path("private-artifacts/process-metrics.json"),
    )?)?;
    ensure!(
        signer_metrics["issue_calls"] == 1
            && signer_metrics["result_queries"] == 0
            && signer_metrics["artifact_queries"] == 1,
        "updated-order signer request count mismatch"
    );

    verify_updated_certificate_rows(UpdatedCertificateRowsContext {
        pool: admin_pool,
        setup,
        account_id,
        previous_order_id,
        updated_order_id: &updated_order_id,
        first_certificate,
        updated_pem: &updated_pem,
        issuer_root_sha256: &issuer_root_sha256,
    })
    .await?;
    revocation_crl_snapshot::run(
        admin_pool,
        setup,
        account_id,
        previous_order_id,
        &updated_order_id,
    )
    .await?;
    previous_order.refresh().await?;
    updated_order.refresh().await?;
    ensure!(previous_order.state().status == OrderStatus::Valid);
    ensure!(updated_order.state().status == OrderStatus::Valid);
    ensure!(previous_order.certificate().await?.as_deref() == Some(old_pem.as_str()));
    ensure!(updated_order.certificate().await?.as_deref() == Some(updated_pem.as_str()));
    println!(
        "T6.2-A same-name new-order update passed with two retained certificates and issuance audits."
    );
    Ok(())
}

struct UpdatedCertificateRowsContext<'a> {
    pool: &'a PgPool,
    setup: &'a order_support::DomainSetup,
    account_id: &'a str,
    previous_order_id: &'a str,
    updated_order_id: &'a str,
    first_certificate: &'a IssuedCertificateEvidence,
    updated_pem: &'a str,
    issuer_root_sha256: &'a str,
}

async fn verify_updated_certificate_rows(context: UpdatedCertificateRowsContext<'_>) -> Result<()> {
    let UpdatedCertificateRowsContext {
        pool,
        setup,
        account_id,
        previous_order_id,
        updated_order_id,
        first_certificate,
        updated_pem,
        issuer_root_sha256,
    } = context;
    let order_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_orders
         WHERE account_id = $1 AND id IN ($2, $3) AND status = 'valid'",
    )
    .bind(account_id)
    .bind(previous_order_id)
    .bind(updated_order_id)
    .fetch_one(pool)
    .await?;
    ensure!(order_count == 2);
    let certificate_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_certificates
         WHERE trust_domain_id = $1 AND account_id = $2 AND order_id IN ($3, $4)",
    )
    .bind(&setup.trust_domain_id)
    .bind(account_id)
    .bind(previous_order_id)
    .bind(updated_order_id)
    .fetch_one(pool)
    .await?;
    ensure!(certificate_count == 2);

    let previous = db::get_private_acme_certificate(
        pool,
        &setup.trust_domain_id,
        account_id,
        previous_order_id,
    )
    .await?
    .context("previous certificate row disappeared")?;
    let updated = db::get_private_acme_certificate(
        pool,
        &setup.trust_domain_id,
        account_id,
        updated_order_id,
    )
    .await?
    .context("updated certificate row is missing")?;
    ensure!(
        previous.chain_pem == first_certificate.certificate_pem
            && previous.certificate_sha256 == first_certificate.certificate_sha256
            && previous.public_key_sha256 == first_certificate.public_key_sha256
            && previous.serial_number == first_certificate.serial_number,
        "new order changed the previous certificate row"
    );
    ensure!(
        updated.chain_pem == updated_pem
            && updated.issuer_root_sha256 == issuer_root_sha256
            && updated.certificate_sha256 != previous.certificate_sha256
            && updated.public_key_sha256 != previous.public_key_sha256
            && updated.serial_number != previous.serial_number,
        "same-name update did not persist a distinct verified certificate"
    );
    for order_id in [previous_order_id, updated_order_id] {
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs
             WHERE event_type = 'private_acme.certificate.issued' AND detail LIKE $1",
        )
        .bind(format!("%order_id={order_id};%"))
        .fetch_one(pool)
        .await?;
        ensure!(
            audit_count == 1,
            "certificate issuance audit count mismatch"
        );
    }
    Ok(())
}
