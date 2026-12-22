//! PostgreSQL 17 acceptance for external issuer fail-closed behavior.
//!
//! The metadata-only submission boundary currently accepts only the synthetic
//! test provider. An external provider may be registered for future provider
//! integration, but it must not advance an order without a reviewed signer
//! implementation.

use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RegisterIssuerProviderParams,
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
async fn external_provider_cannot_advance_synthetic_issuance() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (domain, profile, provider, verified) = create_context(&pool, &suffix).await?;
    let enrollment = db::create_enrollment(
        &pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("external-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        &pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("external-order-{suffix}"),
        },
    )
    .await?;
    let request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    let signer = SyntheticCertificateSigner::new(format!("external-test-{suffix}"))?;
    let result = submit_synthetic_certificate_issuance(
        &pool,
        &request,
        &verified,
        &signer,
        (Utc::now() - Duration::minutes(1)).naive_utc(),
        (Utc::now() + Duration::hours(1)).naive_utc(),
    )
    .await
    .expect_err("external provider must not use synthetic issuance");
    assert!(matches!(result, CertificateIssuanceError::Database(_)));
    assert!(result
        .to_string()
        .contains("private_ca_issuance_order_binding_mismatch:issuer_provider"));

    let stored_order = db::get_certificate_order(&pool, &order.id)
        .await?
        .expect("order must remain readable");
    assert_eq!(stored_order.status, "pending");
    let issued_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&order.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(issued_count, 0);
    Ok(())
}

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for external provider acceptance");
    let pool = PgPoolOptions::new()
        .max_connections(4)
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

async fn create_context(
    pool: &PgPool,
    suffix: &str,
) -> anyhow::Result<(
    keylo::models::TrustDomain,
    keylo::models::CertificateProfile,
    keylo::models::IssuerProvider,
    keylo::private_ca_csr::VerifiedCertificateRequest,
)> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("private-ca-external-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "external-provider-leaf",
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
            name: "external-provider",
            provider_type: "external",
            endpoint: Some("https://issuer.invalid"),
        },
    )
    .await?;
    let verified = verify_csr(CSR_DER).expect("CSR fixture must verify");
    Ok((domain, profile, provider, verified))
}
