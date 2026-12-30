//! Connect the product recovery operation to the restricted worker and test CA.

use std::{sync::Arc, time::Duration};

use anyhow::{ensure, Context, Result};
use chrono::Utc;
use keylo::{
    db,
    private_ca_chain::verify_certificate_chain,
    private_ca_renewal_csr_source::RenewalCsrSourceClient,
    private_ca_renewal_issuer::{RenewalIssuerClient, RenewalIssuerLookup},
    private_ca_renewal_runtime::run_private_ca_renewal_once_with_issuer,
    scheduler_worker::SchedulerWorker,
};
use sqlx::PgPool;

use super::{
    business, dual_actor, http, renewal_issuer_process, requests,
    runtime_fixture::{generate_csr, seed_failed_task, seed_fixture, start_source, TestDirectory},
    seed,
};

pub(super) async fn exercise(admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let ca = renewal_issuer_process::TestRenewalCa::new()?;
    let csr = generate_csr()?;
    let fixture = seed_fixture(admin, &csr, ca.root_sha256()).await?;
    let task = seed_failed_task(admin, &fixture).await?;
    let now = Utc::now().naive_utc();
    let claim = db::private_ca_renewal_signer_call::claim_renewal_signer_call(
        admin,
        fixture.policy.identity(),
        now,
    )
    .await?;
    ensure!(
        claim == db::private_ca_renewal_signer_call::RenewalSignerCallClaim::Start,
        "original signer claim"
    );
    let directory = TestDirectory::new()?;
    let (_source, socket) = start_source(&directory.0, &csr)?;
    let _ca = ca.start(&fixture.policy, 0)?;
    let uid = unsafe { libc::geteuid() };
    let issuer = Arc::new(RenewalIssuerClient::new(
        ca.socket_path(),
        uid,
        Duration::from_secs(10),
    ));
    let source = Arc::new(RenewalCsrSourceClient::new(
        socket,
        uid,
        Duration::from_secs(10),
    ));
    let policies = Arc::new(serde_json::from_value(fixture.policy_json.clone())?);

    // The CA completes the original request while the application loses its response.
    let original = issuer.issue(&fixture.policy, &csr).await?;
    let original_hash = original.result().certificate_sha256().to_owned();
    ensure!(ca.sign_count()? == 1, "original signature missing");
    let business = business::BusinessFixture::create(admin, runtime).await?;
    for permission in [
        "keylo-console-platform-certificates-read",
        "keylo-console-platform-certificates-write",
    ] {
        db::assign_permission_to_role(admin, business::PLATFORM_ADMIN, permission).await?;
    }
    let source_record = seed::Source {
        certificate: fixture.source_id.clone(),
        task,
        target_order: fixture.order_id.clone(),
    };
    let (browser, version) = enqueue(&business, &source_record).await?;

    let worker = SchedulerWorker::new(runtime.clone(), "console-recovery-test", 1, 60)?;
    let report = run_private_ca_renewal_once_with_issuer(
        &worker,
        runtime,
        source,
        issuer.clone(),
        policies,
        now,
    )
    .await?
    .context("recovery was not claimed")?;
    worker.shutdown(Duration::from_secs(1)).await;
    verify_result(
        admin,
        &fixture,
        &ca,
        &issuer,
        &original_hash,
        &report.task_id,
    )
    .await?;
    let terminal = requests::read(&business, &browser, &fixture.source_id).await?;
    http::expect(&terminal, 409, Some("invalid_transition"))?;
    let repeated = requests::post(
        &business,
        &browser,
        &fixture.source_id,
        &version,
        &requests::key(),
        None,
    )
    .await?;
    http::expect(&repeated, 409, Some("invalid_transition"))?;
    Ok(())
}

async fn enqueue(
    business: &business::BusinessFixture,
    source_record: &seed::Source,
) -> Result<(http::Browser, String)> {
    let (browser, user, seed) = dual_actor::sign_in(business).await?;
    let operation = requests::key();
    let version = requests::version(business, &browser, &source_record.certificate).await?;
    let proof = requests::proof(
        business,
        (&browser, &user, &seed),
        &source_record.certificate,
        &version,
        &operation,
    )
    .await?;
    let queued = requests::post(
        business,
        &browser,
        &source_record.certificate,
        &version,
        &operation,
        Some(&proof),
    )
    .await?;
    http::expect(&queued, 202, None)?;
    ensure!(
        queued.body
            == serde_json::json!({"certificate_id":source_record.certificate,"status":"queued"}),
        "unexpected queue response"
    );
    dual_actor::verify(business, source_record, &user, &operation).await?;
    let receipt = browser
        .get(
            &business.org.router,
            &format!("/api/v1/operations/{operation}"),
        )
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed"
            && receipt.body["resource_id"] == source_record.certificate,
        "incorrect operation receipt"
    );
    let replay = requests::post(
        business,
        &browser,
        &source_record.certificate,
        &version,
        &operation,
        None,
    )
    .await?;
    http::expect(&replay, 202, None)?;
    ensure!(replay.body == queued.body, "replay changed response");

    verify_operation_counts(&business.org.admin, &operation).await?;
    Ok((browser, version))
}

async fn verify_operation_counts(pool: &PgPool, operation: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (receipts, audits): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM console_organization_operations WHERE operation_id = $1),
                (SELECT count(*) FROM console_platform_audit_events
                 WHERE operation_id = $1 AND action = 'certificate.renewal_recover')",
    )
    .bind(operation)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(
        receipts == 1 && audits == 1,
        "replay duplicated the receipt or audit"
    );
    Ok(())
}

async fn verify_result(
    admin: &PgPool,
    fixture: &super::runtime_fixture::Fixture,
    ca: &renewal_issuer_process::TestRenewalCa,
    issuer: &RenewalIssuerClient,
    original_hash: &str,
    task: &str,
) -> Result<()> {
    let RenewalIssuerLookup::Completed(receipt) = issuer.query(&fixture.policy).await? else {
        anyhow::bail!("original CA result was not retained");
    };
    let chain = issuer.artifact(&fixture.policy, &receipt).await?;
    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let verified = verify_certificate_chain(&refs)?;
    ensure!(
        verified.root_sha256() == ca.root_sha256() && verified.leaf_sha256() == original_hash,
        "recovered chain differs from the original CA result"
    );
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (count, hash): (i64, Option<String>) = sqlx::query_as(
        "SELECT count(*), min(certificate_sha256) FROM issued_certificates WHERE order_id = $1",
    )
    .bind(&fixture.order_id)
    .fetch_one(&mut *tx)
    .await?;
    let (status, result): (String, serde_json::Value) =
        sqlx::query_as("SELECT status, result FROM scheduler_tasks WHERE id = $1")
            .bind(task)
            .fetch_one(&mut *tx)
            .await?;
    let tasks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal-recovery'
         AND input ->> 'original_task_id' = (SELECT id FROM scheduler_tasks
           WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1)",
    ).bind(&fixture.source_id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    ensure!(
        count == 1
            && hash.as_deref() == Some(original_hash)
            && status == "succeeded"
            && result["order_id"] == fixture.order_id
            && result["certificate_sha256"] == original_hash
            && tasks == 1
            && ca.sign_count()? == 1,
        "recovery must persist the original certificate without signing again"
    );
    Ok(())
}
