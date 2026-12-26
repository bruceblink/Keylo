//! Synthetic metadata for the real-browser recovery test. No signer is started.

use anyhow::{ensure, Context, Result};
use chrono::{Duration, Utc};
use keylo::{
    db::{
        self,
        private_ca_renewal_signer_call::{
            claim_renewal_signer_call, RenewalSignerCallClaim, RenewalSignerCallIdentity,
        },
    },
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
    },
    private_ca_renewal_scheduler::{
        certificate_renewal_idempotency_key, enqueue_certificate_renewal_task,
    },
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Create an issued metadata record and the original, unexecuted renewal claim.
pub async fn seed_recovery(pool: &PgPool, suffix: &str) -> Result<()> {
    ensure!(
        suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid test suffix"
    );
    let now = Utc::now().naive_utc();
    let root = digest(&format!("test-root-{suffix}"));
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("browser-recovery-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "browser-recovery",
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("profile missing")?;
    let issuer = db::register_issuer_provider_with_trusted_root(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "browser-recovery",
            provider_type: "external",
            endpoint: None,
        },
        Some(&root),
    )
    .await?;
    let subject = format!("browser-recovery-{suffix}");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&issuer.id),
            subject: &subject,
            idempotency_key: &format!("browser-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &digest(&subject),
            idempotency_key: &format!("browser-order-{suffix}"),
        },
    )
    .await?;
    let source = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("browser-{suffix}"),
            certificate_sha256: &digest(&format!("certificate-{suffix}")),
            subject: &subject,
            not_before: now - Duration::hours(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await?;
    let candidate = db::list_certificates_due_for_renewal(pool, now, Duration::hours(2), 1000)
        .await?
        .into_iter()
        .find(|item| item.id == source.id)
        .context("source not due")?;
    let task = enqueue_certificate_renewal_task(pool, &candidate, "browser-test")
        .await?
        .task;
    let key = certificate_renewal_idempotency_key(&candidate);
    let request_digest = digest(&format!("request-{suffix}"));
    let renewal = db::create_renewal_order(
        pool,
        db::CreateRenewalOrderParams {
            source_certificate_id: &source.id,
            request_digest: &request_digest,
            idempotency_key: &key,
            as_of: now,
        },
    )
    .await?
    .order;
    let identity = RenewalSignerCallIdentity {
        order_id: renewal.id,
        source_certificate_id: source.id,
        tenant_id: renewal.tenant_id,
        organization_id: renewal.organization_id,
        trust_domain_id: renewal.trust_domain_id,
        profile_id: renewal.profile_id,
        issuer_provider_id: issuer.id,
        trusted_root_sha256: root,
        request_sha256: request_digest,
        policy_sha256: digest(&format!("policy-{suffix}")),
    };
    ensure!(
        claim_renewal_signer_call(pool, &identity, now).await? == RenewalSignerCallClaim::Start,
        "claim not created"
    );
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let updated = sqlx::query("UPDATE scheduler_tasks SET status = 'failed', error_code = 'test_failure', updated_at = NOW() WHERE id = $1 AND status = 'queued'")
        .bind(&task.id).execute(&mut *tx).await?;
    ensure!(updated.rows_affected() == 1, "renewal task not queued");
    tx.commit().await?;
    Ok(())
}

/// Verify the real API persisted exactly one recovery for the original task.
pub async fn assert_recovery(
    pool: &PgPool,
    original_id: &str,
    request_id: &str,
    recovery_id: &str,
) -> Result<()> {
    let request_id = Uuid::parse_str(request_id)?;
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, idempotency_key, status FROM scheduler_tasks WHERE task_type = $1 AND input ->> 'original_task_id' = $2",
    ).bind(db::private_ca_renewal_operations::RECOVERY_TASK_TYPE).bind(original_id).fetch_all(&mut *tx).await?;
    ensure!(rows.len() == 1, "expected one recovery task");
    let (id, key, status) = &rows[0];
    ensure!(
        id == recovery_id
            && key.as_deref()
                == Some(&format!(
                    "private-ca-renewal-recovery:{original_id}:{request_id}"
                ))
            && status == "queued",
        "recovery task mismatch"
    );
    tx.commit().await?;
    Ok(())
}
