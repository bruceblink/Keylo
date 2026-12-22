//! PostgreSQL 17 acceptance for the metadata-only synthetic issuance boundary.
//!
//! This test uses the verified CSR fixture and the real private CA migration.
//! It records only serial/fingerprint metadata; it does not generate or
//! validate a certificate DER/PEM artifact.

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

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for private CA issuance acceptance");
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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn synthetic_issuance_advances_order_and_replays_without_duplicate() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let domain = db::create_trust_domain(
        &pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("private-ca-issuance-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        &pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "synthetic-leaf",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(&pool, &profile.id)
        .await?
        .expect("profile must activate");
    let provider = db::register_issuer_provider(
        &pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "synthetic-issuer",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let verified = verify_csr(CSR_DER).expect("CSR fixture must verify");
    let enrollment = db::create_enrollment(
        &pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        &pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("order-{suffix}"),
        },
    )
    .await?;
    assert_eq!(order.status, "pending");

    let sign_request = CertificateSignRequest::new(
        &domain.name,
        &profile.id,
        &order.id,
        verified.subject(),
        verified.public_key_sha256(),
    )?;
    let signer = SyntheticCertificateSigner::new(format!("issuer-{suffix}"))?;
    let not_before = (Utc::now() - Duration::minutes(1)).naive_utc();
    let not_after = (Utc::now() + Duration::hours(1)).naive_utc();
    let first = submit_synthetic_certificate_issuance(
        &pool,
        &sign_request,
        &verified,
        &signer,
        not_before,
        not_after,
    )
    .await?;
    assert_eq!(first.status, "issued");
    assert_eq!(first.order_id, order.id);
    assert_eq!(first.subject, verified.subject());
    assert_eq!(
        db::get_certificate_order(&pool, &order.id)
            .await?
            .expect("order must remain readable")
            .status,
        "issued"
    );

    let replay = submit_synthetic_certificate_issuance(
        &pool,
        &sign_request,
        &verified,
        &signer,
        not_before,
        not_after,
    )
    .await?;
    assert_eq!(replay.id, first.id);

    let changed_replay = submit_synthetic_certificate_issuance(
        &pool,
        &sign_request,
        &verified,
        &signer,
        not_before,
        not_after + Duration::minutes(1),
    )
    .await
    .expect_err("changed replay must fail closed");
    assert!(matches!(
        changed_replay,
        CertificateIssuanceError::Database(_)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&order.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(count, 1);
    let stored_status: String =
        sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
            .bind(&order.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(stored_status, "issued");
    Ok(())
}
