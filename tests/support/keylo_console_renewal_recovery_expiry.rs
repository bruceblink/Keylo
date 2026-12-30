//! Check product admission against real expired sources and retained history.

use super::{business::BusinessFixture, business_mfa, http, requests as r, seed};
use anyhow::{ensure, Result};
use keylo::{db, keylo_console::browser::token_digest};
use sqlx::PgPool;

async fn verify_binding(pool: &PgPool, source: &seed::Source, status: &str) -> Result<()> {
    let context = db::private_ca_renewal_operations::recovery_context(pool, &source.task).await?;
    ensure!(
        context.metadata.certificate_id == source.certificate
            && context.identity.order_id == source.target_order,
        "expired source must retain its matching original binding"
    );
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (stored, expired): (String, bool) = sqlx::query_as(
        "SELECT status, not_after <= (clock_timestamp() AT TIME ZONE 'UTC')
         FROM issued_certificates WHERE id = $1",
    )
    .bind(&source.certificate)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(stored == status && expired, "incorrect expired source");
    tx.commit().await?;
    Ok(())
}

async fn verify_failure(pool: &PgPool, source: &seed::Source, operation: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (status, response, result, target): (String, i16, String, String) = sqlx::query_as(
        "SELECT o.status, o.response_status, a.result, a.target_id
         FROM console_organization_operations o
         JOIN console_platform_audit_events a ON a.id = o.audit_event_id
         WHERE o.operation_id = $1 AND a.action = 'certificate.renewal_recover'",
    )
    .bind(operation)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        status == "failed" && response == 409 && result == "failed" && target == source.certificate,
        "missing failed receipt or audit"
    );
    let tasks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scheduler_tasks
         WHERE task_type = 'private-ca-certificate-renewal-recovery'
           AND input ->> 'original_task_id' = $1",
    )
    .bind(&source.task)
    .fetch_one(&mut *tx)
    .await?;
    let order_status: String =
        sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
            .bind(&source.target_order)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        tasks == 0 && order_status == "pending",
        "unexpected recovery work"
    );
    tx.commit().await?;
    Ok(())
}

async fn reject_expired(
    f: &BusinessFixture,
    browser: &http::Browser,
    source: &seed::Source,
) -> Result<()> {
    http::expect(
        &r::read(f, browser, &source.certificate).await?,
        409,
        Some("invalid_transition"),
    )?;
    let operation = r::key();
    let version = format!(r#""{}""#, "a".repeat(64));
    let response = r::post(f, browser, &source.certificate, &version, &operation, None).await?;
    http::expect(&response, 409, Some("invalid_transition"))?;
    verify_failure(&f.org.admin, source, &operation).await?;
    let replay = r::post(f, browser, &source.certificate, &version, &operation, None).await?;
    http::expect(&replay, 409, Some("invalid_transition"))?;
    let mut original = response.body;
    let mut replayed = replay.body;
    let original_id = original
        .as_object_mut()
        .and_then(|body| body.remove("request_id"));
    let replay_id = replayed
        .as_object_mut()
        .and_then(|body| body.remove("request_id"));
    ensure!(
        original_id.is_some() && replay_id.is_some() && original_id != replay_id,
        "each request must have its own request ID"
    );
    ensure!(replayed == original, "failed replay changed the response");
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    db::assign_permission_to_role(
        &f.org.admin,
        super::business::PLATFORM_ADMIN,
        "keylo-console-platform-certificates-write",
    )
    .await?;
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    for status in ["issued", "expired"] {
        let source = seed::create_expired(&f.org.admin, status).await?;
        verify_binding(&f.org.admin, &source, status).await?;
        reject_expired(f, &browser, &source).await?;
        verify_binding(&f.org.admin, &source, status).await?;
    }
    proof_remains_unused(f, &browser, &user, &seed).await
}

async fn proof_remains_unused(
    f: &BusinessFixture,
    browser: &http::Browser,
    user: &str,
    seed: &str,
) -> Result<()> {
    let source = seed::create(&f.org.admin, None, true).await?;
    let version = r::version(f, browser, &source.certificate).await?;
    let operation = r::key();
    let proof = r::proof(
        f,
        (browser, user, seed),
        &source.certificate,
        &version,
        &operation,
    )
    .await?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("UPDATE issued_certificates SET status = 'expired' WHERE id = $1")
        .bind(&source.certificate)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let response = r::post(
        f,
        browser,
        &source.certificate,
        &version,
        &operation,
        Some(&proof),
    )
    .await?;
    http::expect(&response, 409, Some("invalid_transition"))?;
    verify_failure(&f.org.admin, &source, &operation).await?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_step_up_proofs WHERE proof_hash = $1")
            .bind(token_digest(&proof))
            .fetch_one(&mut *tx)
            .await?;
    ensure!(count == 1, "rejected request consumed the proof");
    tx.commit().await?;
    Ok(())
}
