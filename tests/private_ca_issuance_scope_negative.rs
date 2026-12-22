#![cfg(unix)]

//! PostgreSQL 17 scope and lifecycle negative acceptance for metadata issuance.
//!
//! The test creates organization-scoped private CA records and proves that a
//! request from another TrustDomain, a retired profile, or a disabled issuer
//! provider cannot advance an order. It stores only metadata and never creates
//! certificate bytes or private-key material.

use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CertificateOrder, CertificateProfile, CreateCertificateOrderParams,
        CreateCertificateProfileParams, CreateEnrollmentParams, CreateTrustDomainParams,
        IssuerProvider, RegisterIssuerProviderParams, TrustDomain,
    },
    private_ca_csr::verify_csr,
    private_ca_issuance::{submit_synthetic_certificate_issuance, CertificateIssuanceError},
    private_ca_signer::CertificateSignRequest,
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

const CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_csr.der");
const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn issuance_scope_and_lifecycle_fail_closed() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let first_org = create_organization(&pool, &suffix, "first").await?;
    let second_org = create_organization(&pool, &suffix, "second").await?;
    let first = create_context(&pool, &suffix, "first", &first_org).await?;
    let second = create_context(&pool, &suffix, "second", &second_org).await?;
    let first_order = create_order(&pool, &first, &format!("first-{suffix}")).await?;
    let signer = SyntheticCertificateSigner::new(format!("scope-negative-{suffix}"))?;
    let not_before = (Utc::now() - Duration::minutes(1)).naive_utc();
    let not_after = (Utc::now() + Duration::hours(1)).naive_utc();

    let wrong_domain_request = CertificateSignRequest::new(
        &second.domain.name,
        &first.profile.id,
        &first_order.order.id,
        first_order.verified.subject(),
        first_order.verified.public_key_sha256(),
    )?;
    let wrong_domain = submit_synthetic_certificate_issuance(
        &pool,
        &wrong_domain_request,
        &first_order.verified,
        &signer,
        not_before,
        not_after,
    )
    .await
    .expect_err("a different TrustDomain must not issue the order");
    assert_order_binding_mismatch(wrong_domain);
    assert_order_state(&pool, &first_order.order, "pending").await?;

    let second_order = create_order(&pool, &second, &format!("second-{suffix}")).await?;
    let wrong_profile_request = CertificateSignRequest::new(
        &second.domain.name,
        &first.profile.id,
        &second_order.order.id,
        second_order.verified.subject(),
        second_order.verified.public_key_sha256(),
    )?;
    let wrong_profile = submit_synthetic_certificate_issuance(
        &pool,
        &wrong_profile_request,
        &second_order.verified,
        &signer,
        not_before,
        not_after,
    )
    .await
    .expect_err("a profile from another organization must not issue the order");
    assert_order_binding_mismatch(wrong_profile);
    assert_order_state(&pool, &second_order.order, "pending").await?;

    sqlx::query("UPDATE certificate_profiles SET status = 'retired' WHERE id = $1")
        .bind(&first.profile.id)
        .execute(&pool)
        .await?;
    let retired = submit_synthetic_certificate_issuance(
        &pool,
        &first_order.request,
        &first_order.verified,
        &signer,
        not_before,
        not_after,
    )
    .await
    .expect_err("a retired profile must not issue an order");
    assert_order_binding_mismatch(retired);
    assert_order_state(&pool, &first_order.order, "pending").await?;

    sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
        .bind(&second.provider.id)
        .execute(&pool)
        .await?;
    let disabled = submit_synthetic_certificate_issuance(
        &pool,
        &second_order.request,
        &second_order.verified,
        &signer,
        not_before,
        not_after,
    )
    .await
    .expect_err("a disabled provider must not issue an order");
    assert_order_binding_mismatch(disabled);
    assert_order_state(&pool, &second_order.order, "pending").await?;
    Ok(())
}

struct IssuanceContext {
    domain: TrustDomain,
    profile: CertificateProfile,
    provider: IssuerProvider,
    verified: keylo::private_ca_csr::VerifiedCertificateRequest,
}

struct IssuanceOrder {
    order: CertificateOrder,
    request: CertificateSignRequest,
    verified: keylo::private_ca_csr::VerifiedCertificateRequest,
}

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for private CA scope acceptance");
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect(&database_url)
        .await
        .expect("connect PostgreSQL 17 acceptance database");
    db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL migrations");
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("private CA migration must be rerunnable");
    pool
}

async fn create_organization(pool: &PgPool, suffix: &str, label: &str) -> anyhow::Result<String> {
    let tenant_id = format!("private-ca-scope-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Private CA scope acceptance tenant")
    .execute(pool)
    .await?;
    let organization_id = format!("private-ca-scope-org-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Private CA scope acceptance organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    Ok(organization_id)
}

async fn create_context(
    pool: &PgPool,
    suffix: &str,
    label: &str,
    organization_id: &str,
) -> anyhow::Result<IssuanceContext> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(organization_id),
            name: &format!("private-ca-scope-{label}-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "scope-leaf",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .expect("profile must activate");
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "scope-issuer",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let verified = verify_csr(CSR_DER).expect("CSR fixture must verify");
    Ok(IssuanceContext {
        domain,
        profile,
        provider,
        verified,
    })
}

async fn create_order(
    pool: &PgPool,
    context: &IssuanceContext,
    idempotency_suffix: &str,
) -> anyhow::Result<IssuanceOrder> {
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &context.domain.id,
            profile_id: &context.profile.id,
            issuer_provider_id: Some(&context.provider.id),
            subject: context.verified.subject(),
            idempotency_key: &format!("scope-enrollment-{idempotency_suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: context.verified.request_sha256(),
            idempotency_key: &format!("scope-order-{idempotency_suffix}"),
        },
    )
    .await?;
    let request = CertificateSignRequest::new(
        &context.domain.name,
        &context.profile.id,
        &order.id,
        context.verified.subject(),
        context.verified.public_key_sha256(),
    )?;
    Ok(IssuanceOrder {
        order,
        request,
        verified: context.verified.clone(),
    })
}

fn assert_order_binding_mismatch(error: CertificateIssuanceError) {
    assert!(matches!(error, CertificateIssuanceError::Database(_)));
    assert!(error
        .to_string()
        .contains("private_ca_issuance_order_binding_mismatch"));
}

async fn assert_order_state(
    pool: &PgPool,
    order: &CertificateOrder,
    status: &str,
) -> anyhow::Result<()> {
    let stored = db::get_certificate_order(pool, &order.id)
        .await?
        .expect("order must remain readable");
    assert_eq!(stored.status, status);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&order.id)
            .fetch_one(pool)
            .await?;
    assert_eq!(count, 0);
    Ok(())
}
