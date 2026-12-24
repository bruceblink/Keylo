//! Verify an ACME same-name update through a second real order.

use super::{order_support, real_issuance, verify_client_order, LocalDnsService, TestCa};
use anyhow::{ensure, Context as AnyhowContext, Result};
use instant_acme::{Account, Identifier, NewOrder, Order, OrderStatus};
use keylo::db;
use sqlx::PgPool;
use std::path::{Path, PathBuf};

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

pub(super) async fn run(context: Context<'_>) -> Result<IssuedCertificateEvidence> {
    let account_id = context
        .account
        .id()
        .rsplit('/')
        .next()
        .context("account ID missing")?;
    let previous_order_id = context.first_certificate.order_id.as_str();
    let old_pem = context
        .previous_order
        .certificate()
        .await?
        .context("previous ACME certificate was not available")?;
    ensure!(old_pem == context.first_certificate.certificate_pem);
    real_issuance::verify_certificate_for_client(
        &context.signing_ca.path("root.pem"),
        &old_pem,
        &context.first_certificate.client_key,
        context.dns_name,
    )?;
    let mut updated = issue_updated_order(&context, account_id).await?;
    let Context {
        admin_pool,
        setup,
        previous_order,
        first_certificate,
        ..
    } = context;

    verify_updated_certificate_rows(UpdatedCertificateRowsContext {
        pool: admin_pool,
        setup,
        account_id,
        previous_order_id,
        updated_order_id: &updated.order_id,
        first_certificate,
        updated_pem: &updated.certificate_pem,
        issuer_root_sha256: &updated.issuer_root_sha256,
    })
    .await?;
    previous_order.refresh().await?;
    updated.order.refresh().await?;
    ensure!(previous_order.state().status == OrderStatus::Valid);
    ensure!(updated.order.state().status == OrderStatus::Valid);
    ensure!(previous_order.certificate().await?.as_deref() == Some(old_pem.as_str()));
    ensure!(
        updated.order.certificate().await?.as_deref() == Some(updated.certificate_pem.as_str())
    );
    let updated_certificate = db::get_private_acme_certificate(
        admin_pool,
        &setup.trust_domain_id,
        account_id,
        &updated.order_id,
    )
    .await?
    .context("updated certificate row disappeared after renewal acceptance")?;
    println!(
        "T6.2-A same-name new-order update passed with two retained certificates and issuance audits."
    );
    Ok(IssuedCertificateEvidence {
        order_id: updated.order_id,
        certificate_pem: updated.certificate_pem,
        certificate_sha256: updated_certificate.certificate_sha256,
        public_key_sha256: updated_certificate.public_key_sha256,
        serial_number: updated_certificate.serial_number,
        client_key: updated.client_key,
    })
}

pub(super) async fn verify_revocation_snapshot(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    account_id: &str,
    first_order_id: &str,
    second_order_id: &str,
    third_order_id: &str,
) -> Result<()> {
    revocation_crl_snapshot::run(
        pool,
        setup,
        account_id,
        first_order_id,
        second_order_id,
        third_order_id,
    )
    .await
}

struct UpdatedOrderDelivery {
    order: Order,
    order_id: String,
    client_key: PathBuf,
    certificate_pem: String,
    issuer_root_sha256: String,
}

async fn issue_updated_order(
    context: &Context<'_>,
    account_id: &str,
) -> Result<UpdatedOrderDelivery> {
    let Context {
        runtime_pool,
        setup,
        account,
        dns,
        dns_name,
        test_root,
        ..
    } = context;
    let identifiers = [Identifier::Dns((*dns_name).to_owned())];
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    let order_id = order
        .url()
        .rsplit('/')
        .next()
        .context("updated order URL has no ID")?
        .to_owned();
    verify_client_order(&mut order, dns, dns_name).await?;
    let (csr_der, client_key) = real_issuance::create_client_csr(test_root, dns_name)?;
    let verified_csr = keylo::private_acme_finalize::verify_acme_finalize_csr(&csr_der)?;
    db::private_acme_finalize::record_private_acme_finalize_request(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        &order_id,
        &verified_csr,
    )
    .await?;
    let policy = db::private_acme_finalize::prepare_private_acme_signer_policy(
        runtime_pool,
        &setup.trust_domain_id,
        account_id,
        &order_id,
        &verified_csr,
    )
    .await?;
    let delivered =
        finalize_updated_order(context, &mut order, &csr_der, &client_key, policy).await?;
    Ok(UpdatedOrderDelivery {
        order,
        order_id,
        client_key,
        certificate_pem: delivered.0,
        issuer_root_sha256: delivered.1,
    })
}

async fn finalize_updated_order(
    context: &Context<'_>,
    order: &mut Order,
    csr_der: &[u8],
    client_key: &Path,
    policy: keylo::private_acme_signer::AcmeFinalizeSignerPolicy,
) -> Result<(String, String)> {
    let (_, _, issuer_certificate, issuer_key) = context.signing_ca.issuer_provider_files();
    let socket_path = context.signing_ca.socket_path().clone();
    let policy_json = policy.to_config_json()?;
    let issuer_root_sha256 = context.signing_ca.root_sha256()?;
    let signer = real_issuance::start_signer_process(real_issuance::SignerProcessConfig {
        socket_path: &socket_path,
        policy_json: &policy_json,
        issuer_provider_id: &context.setup.issuer_provider_id,
        root_sha256: &issuer_root_sha256,
        signing_ca: context.signing_ca,
        issuer_certificate: &issuer_certificate,
        issuer_key: &issuer_key,
        issue_response_delay_ms: 0,
    })
    .await?;
    order.finalize_csr(csr_der).await?;
    ensure!(order.state().status == OrderStatus::Valid);
    let certificate_pem = order
        .certificate()
        .await?
        .context("updated order did not return a certificate")?;
    ensure!(!certificate_pem.contains("PRIVATE KEY"));
    real_issuance::verify_certificate_for_client(
        &context.signing_ca.path("root.pem"),
        &certificate_pem,
        client_key,
        context.dns_name,
    )?;
    ensure!(
        signer.wait().await?.success(),
        "updated-order CA process failed"
    );
    ensure!(
        !socket_path.exists(),
        "updated-order signer left its socket"
    );
    let metrics: serde_json::Value = serde_json::from_slice(&std::fs::read(
        context
            .signing_ca
            .path("private-artifacts/process-metrics.json"),
    )?)?;
    ensure!(
        metrics["issue_calls"] == 1
            && metrics["result_queries"] == 0
            && metrics["artifact_queries"] == 1,
        "updated-order signer request count mismatch"
    );
    Ok((certificate_pem, issuer_root_sha256))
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
