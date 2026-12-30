//! Synthetic certificate, order, signer claim and scheduler history.

use anyhow::{Context, Result};
use chrono::{Duration, NaiveDateTime, Utc};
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
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) struct Source {
    pub certificate: String,
    pub task: String,
    pub target_order: String,
}

/// Build the same binding as a pending renewal, without sending a signing request.
pub(crate) async fn create(
    pool: &PgPool,
    organization: Option<&str>,
    claim: bool,
) -> Result<Source> {
    create_at(pool, organization, claim, Utc::now().naive_utc()).await
}

/// Create a binding while the source was valid, then optionally mark it expired.
pub(crate) async fn create_expired(pool: &PgPool, status: &str) -> Result<Source> {
    let as_of = Utc::now().naive_utc() - Duration::hours(2);
    let source = create_at(pool, None, true, as_of).await?;
    if status == "expired" {
        let mut tx = pool.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::query("UPDATE issued_certificates SET status = 'expired' WHERE id = $1")
            .bind(&source.certificate)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(source)
}

async fn create_at(
    pool: &PgPool,
    organization: Option<&str>,
    claim: bool,
    now: NaiveDateTime,
) -> Result<Source> {
    let suffix = Uuid::new_v4().simple().to_string();
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: organization,
            name: &format!("recovery-{suffix}.example.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "recovery",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("profile")?;
    let root = "a".repeat(64);
    let provider = db::register_issuer_provider_with_trusted_root(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "recovery",
            provider_type: "external",
            endpoint: None,
        },
        Some(&root),
    )
    .await?;
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: "CN=Recovery Test",
            idempotency_key: &suffix,
        },
    )
    .await?;
    let original = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &"b".repeat(64),
            idempotency_key: &suffix,
        },
    )
    .await?;
    let source = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &original.id,
            serial_number: &suffix,
            certificate_sha256: &format!("{suffix}{suffix}"),
            subject: "CN=Recovery Test",
            not_before: now - Duration::hours(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await?;
    let candidate = db::list_certificates_due_for_renewal(pool, now, Duration::hours(2), 100)
        .await?
        .into_iter()
        .find(|c| c.id == source.id)
        .context("missing due source")?;
    let target = db::create_renewal_order(
        pool,
        db::CreateRenewalOrderParams {
            source_certificate_id: &source.id,
            request_digest: &"d".repeat(64),
            idempotency_key: &certificate_renewal_idempotency_key(&candidate),
            as_of: now,
        },
    )
    .await?
    .order;
    if claim {
        let identity = RenewalSignerCallIdentity {
            order_id: target.id.clone(),
            source_certificate_id: source.id.clone(),
            tenant_id: source.tenant_id.clone(),
            organization_id: source.organization_id.clone(),
            trust_domain_id: domain.id,
            profile_id: profile.id,
            issuer_provider_id: provider.id,
            trusted_root_sha256: root,
            request_sha256: "d".repeat(64),
            policy_sha256: "e".repeat(64),
        };
        anyhow::ensure!(
            claim_renewal_signer_call(pool, &identity, now).await? == RenewalSignerCallClaim::Start
        );
    }
    let task = enqueue_certificate_renewal_task(pool, &candidate, "recovery-test")
        .await?
        .task;
    sqlx::query("UPDATE scheduler_tasks SET status = 'failed', error_code = 'private_ca_renewal_issuer_outcome_unknown' WHERE id = $1")
        .bind(&task.id).execute(pool).await?;
    Ok(Source {
        certificate: source.id,
        task: task.id,
        target_order: target.id,
    })
}
