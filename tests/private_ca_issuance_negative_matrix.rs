#![cfg(unix)]

//! PostgreSQL 17 negative matrix for metadata-only private CA issuance.
//!
//! The matrix proves that malformed signer metadata, uniqueness conflicts and
//! changed replays fail closed. It stores only metadata and does not generate
//! or persist certificate bytes, private keys or signer credentials.

use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CertificateOrder, CertificateProfile, CreateCertificateOrderParams,
        CreateCertificateProfileParams, CreateEnrollmentParams, CreateTrustDomainParams,
        IssuerProvider, RegisterIssuerProviderParams, TrustDomain,
    },
    private_ca_csr::{verify_csr, VerifiedCertificateRequest},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

const CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_csr.der");
const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");
const UNKNOWN_DIGEST: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn issuance_negative_matrix_keeps_orders_and_rows_consistent() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (domain, profile, provider, verified) = create_context(&pool, &suffix).await?;
    let first = create_order(
        &pool,
        &domain,
        &profile,
        &provider,
        &verified,
        &format!("first-{suffix}"),
    )
    .await?;
    let second = create_order(
        &pool,
        &domain,
        &profile,
        &provider,
        &verified,
        &format!("second-{suffix}"),
    )
    .await?;
    let signer = SyntheticCertificateSigner::new(format!("negative-{suffix}"))?;
    let not_before = (Utc::now() - Duration::minutes(1)).naive_utc();
    let not_after = (Utc::now() + Duration::hours(1)).naive_utc();

    assert!(
        CertificateSignResult::new("serial", "not-a-digest").is_err(),
        "invalid signer digest must be rejected before database submission"
    );
    let invalid_digest = db::record_synthetic_issued_certificate(
        &pool,
        &second.request,
        &second.verified,
        "invalid-result-serial",
        "not-a-digest",
        not_before,
        not_after,
    )
    .await
    .expect_err("invalid signer digest must fail closed");
    assert!(invalid_digest
        .to_string()
        .contains("certificate_sha256_invalid"));
    assert_order_state(&pool, &second.order, "pending", 0).await?;

    let first_issued = keylo::private_ca_issuance::submit_synthetic_certificate_issuance(
        &pool,
        &first.request,
        &first.verified,
        &signer,
        not_before,
        not_after,
    )
    .await?;
    let replay = keylo::private_ca_issuance::submit_synthetic_certificate_issuance(
        &pool,
        &first.request,
        &first.verified,
        &signer,
        not_before,
        not_after,
    )
    .await?;
    assert_eq!(replay.id, first_issued.id);

    let duplicate_serial = db::record_synthetic_issued_certificate(
        &pool,
        &second.request,
        &second.verified,
        &first_issued.serial_number,
        UNKNOWN_DIGEST,
        not_before,
        not_after,
    )
    .await
    .expect_err("duplicate serial must fail closed");
    assert_unique_violation(
        &duplicate_serial,
        "issued_certificates_legacy_scope_serial_unique",
    );
    assert_order_state(&pool, &second.order, "pending", 0).await?;

    let duplicate_fingerprint = db::record_synthetic_issued_certificate(
        &pool,
        &second.request,
        &second.verified,
        "unique-negative-serial",
        &first_issued.certificate_sha256,
        not_before,
        not_after,
    )
    .await
    .expect_err("duplicate certificate fingerprint must fail closed");
    assert_unique_violation(
        &duplicate_fingerprint,
        "issued_certificates_scope_fingerprint_unique",
    );
    assert_order_state(&pool, &second.order, "pending", 0).await?;

    let changed_replay = keylo::private_ca_issuance::submit_synthetic_certificate_issuance(
        &pool,
        &first.request,
        &first.verified,
        &signer,
        not_before,
        not_after + Duration::minutes(1),
    )
    .await
    .expect_err("changed replay must fail closed");
    match changed_replay {
        keylo::private_ca_issuance::CertificateIssuanceError::Database(error) => {
            assert_eq!(error.to_string(), "private_ca_issuance_replay_mismatch");
        }
        _ => panic!("changed replay must fail at the database boundary"),
    }
    assert_order_state(&pool, &first.order, "issued", 1).await?;
    Ok(())
}

fn assert_unique_violation(error: &anyhow::Error, expected_index: &str) {
    let database_error = error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
        .expect("duplicate certificate must return a PostgreSQL error");
    assert_eq!(database_error.code().as_deref(), Some("23505"));
    assert_eq!(database_error.constraint(), Some(expected_index));
}

struct IssuanceOrder {
    order: CertificateOrder,
    verified: VerifiedCertificateRequest,
    request: CertificateSignRequest,
}

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for private CA negative acceptance");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .expect("connect PostgreSQL 17 acceptance database");
    db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL migrations");
    // The historical migration can recreate an index replaced by a later
    // migration. Exercise its rerun inside a transaction and discard its DDL.
    let mut replay = pool.begin().await.expect("begin migration replay");
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&mut *replay)
        .await
        .expect("private CA migration must be rerunnable");
    let historical_index: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.issued_certificates_scope_serial_unique') IS NOT NULL",
    )
    .fetch_one(&mut *replay)
    .await
    .expect("inspect historical migration replay");
    assert!(historical_index);
    replay.rollback().await.expect("roll back migration replay");
    let current_indexes: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT
           to_regclass('public.issued_certificates_scope_serial_unique') IS NULL,
           to_regclass('public.issued_certificates_legacy_scope_serial_unique') IS NOT NULL,
           to_regclass('public.issued_certificates_issuer_serial_unique') IS NOT NULL,
           to_regclass('public.issued_certificates_scope_fingerprint_unique') IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect current migration indexes");
    assert_eq!(current_indexes, (true, true, true, true));
    pool
}

async fn create_context(
    pool: &PgPool,
    suffix: &str,
) -> anyhow::Result<(
    TrustDomain,
    CertificateProfile,
    IssuerProvider,
    VerifiedCertificateRequest,
)> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("private-ca-negative-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "negative-leaf",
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
            name: "negative-issuer",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let verified = verify_csr(CSR_DER).expect("CSR fixture must verify");
    Ok((domain, profile, provider, verified))
}

async fn create_order(
    pool: &PgPool,
    domain: &TrustDomain,
    profile: &CertificateProfile,
    provider: &IssuerProvider,
    verified: &VerifiedCertificateRequest,
    idempotency_suffix: &str,
) -> anyhow::Result<IssuanceOrder> {
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: verified.subject(),
            idempotency_key: &format!("enrollment-{idempotency_suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: verified.request_sha256(),
            idempotency_key: &format!("order-{idempotency_suffix}"),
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
    Ok(IssuanceOrder {
        order,
        verified: verified.clone(),
        request,
    })
}

async fn assert_order_state(
    pool: &PgPool,
    order: &CertificateOrder,
    expected_status: &str,
    expected_count: i64,
) -> anyhow::Result<()> {
    let stored = db::get_certificate_order(pool, &order.id)
        .await?
        .expect("order must remain readable");
    assert_eq!(stored.status, expected_status);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&order.id)
            .fetch_one(pool)
            .await?;
    assert_eq!(count, expected_count);
    Ok(())
}
