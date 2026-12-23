//! CRL refresh task live metadata revalidation acceptance.
//!
//! The ignored test uses a fresh PostgreSQL 17 database. It only reads the
//! metadata-only CRL snapshot and never signs, distributes or updates a task.

use anyhow::Context;
use chrono::Duration;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
    },
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, parse_private_ca_crl_refresh_task_input,
        prepare_private_ca_crl_refresh_task, revalidate_private_ca_crl_refresh_task,
        PRIVATE_CA_CRL_METADATA_INVALID, PRIVATE_CA_CRL_TASK_STALE,
    },
};
use sha2::Digest;
use uuid::Uuid;

#[path = "support/private_ca_crl.rs"]
mod private_ca_support;

use private_ca_support::{drop_database, fixed_time, fresh_database};

async fn organization(pool: &sqlx::PgPool, suffix: &str) -> anyhow::Result<(String, String)> {
    let tenant_id = format!("crl-revalidation-tenant-{suffix}");
    let organization_id = format!("crl-revalidation-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("CRL revalidation tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("CRL revalidation organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    Ok((tenant_id, organization_id))
}

async fn ca_context(pool: &sqlx::PgPool, suffix: &str) -> anyhow::Result<(String, String, String)> {
    let (_, organization_id) = organization(pool, suffix).await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("crl-revalidation-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "crl-revalidation-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("CRL revalidation profile must exist")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "crl-revalidation-synthetic",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    Ok((domain.id, profile.id, provider.id))
}

async fn issue(
    pool: &sqlx::PgPool,
    domain_id: &str,
    profile_id: &str,
    provider_id: &str,
    suffix: &str,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let subject = format!("spiffe://{suffix}.test/workload/crl-revalidation");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("crl-revalidation-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(sha2::Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("crl-revalidation-order-{suffix}"),
        },
    )
    .await?;
    let as_of = fixed_time("2026-12-25T17:30:00");
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("crl-revalidation-serial-{suffix}"),
            certificate_sha256: &hex::encode(sha2::Sha256::digest(
                format!("crl-revalidation-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after: as_of + Duration::hours(1),
        },
    )
    .await
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn crl_refresh_task_revalidation_accepts_exact_snapshot_and_classifies_stale_state(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let (domain_id, profile_id, provider_id) = ca_context(&pool, &suffix).await?;
        let certificate = issue(&pool, &domain_id, &profile_id, &provider_id, &suffix).await?;
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &certificate.id,
                reason: "keyCompromise",
            },
        )
        .await?
        .context("revalidation certificate must be revoked")?;

        let snapshot = db::list_certificate_revocation_list_snapshot(&pool, &domain_id).await?;
        let input = build_private_ca_crl_refresh_task_input(&snapshot)?;
        let metadata = parse_private_ca_crl_refresh_task_input(&input)?;
        let current = revalidate_private_ca_crl_refresh_task(&pool, &metadata).await?;
        assert_eq!(current, snapshot);
        let prepared = prepare_private_ca_crl_refresh_task(&pool, &input).await?;
        assert_eq!(prepared, snapshot);

        let mut changed_fingerprint = input.clone();
        changed_fingerprint["snapshot_sha256"] = serde_json::json!("b".repeat(64));
        let stale = prepare_private_ca_crl_refresh_task(&pool, &changed_fingerprint)
            .await
            .expect_err("changed fingerprint must be stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);

        let mut changed_count = input.clone();
        changed_count["revoked_entry_count"] = serde_json::json!(9);
        let stale = prepare_private_ca_crl_refresh_task(&pool, &changed_count)
            .await
            .expect_err("changed revoked count must be stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);

        let mut changed_domain = input.clone();
        changed_domain["trust_domain"] = serde_json::json!("other.example.test");
        let stale = prepare_private_ca_crl_refresh_task(&pool, &changed_domain)
            .await
            .expect_err("changed trust-domain name must be stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);

        let mut missing_domain = input.clone();
        missing_domain["trust_domain_id"] = serde_json::json!("missing-crl-domain");
        let stale = prepare_private_ca_crl_refresh_task(&pool, &missing_domain)
            .await
            .expect_err("missing trust domain must be stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);

        sqlx::query("UPDATE trust_domains SET status = 'disabled' WHERE id = $1")
            .bind(&domain_id)
            .execute(&pool)
            .await?;
        let stale = prepare_private_ca_crl_refresh_task(&pool, &input)
            .await
            .expect_err("disabled trust domain must be stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);

        let mut malformed = input;
        malformed["unexpected"] = serde_json::json!(true);
        let invalid = prepare_private_ca_crl_refresh_task(&pool, &malformed)
            .await
            .expect_err("malformed metadata must fail before database access");
        assert_eq!(invalid.to_string(), PRIVATE_CA_CRL_METADATA_INVALID);
        assert!(!invalid.is_retryable());
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
