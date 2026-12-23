//! CRL refresh artifact preparation acceptance.
//!
//! The pure tests cover classification before database access. The ignored
//! test uses a fresh PostgreSQL 17 database to revalidate a revoked snapshot,
//! then binds a signed public CRL and rejects stale or mismatched results.

use anyhow::Context;
use chrono::Duration;
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
    },
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_refresh_execution::{
        prepare_private_ca_crl_refresh_artifact, PrivateCaCrlRefreshExecutionPreparationError,
    },
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, PRIVATE_CA_CRL_TASK_STALE,
    },
    private_ca_crl_signer::CrlSignerResult,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[path = "support/private_ca_crl.rs"]
mod private_ca_support;

use private_ca_support::{drop_database, fixed_time, fresh_database};

const SIGNED_CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const SIGNED_CRL_ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

#[tokio::test]
async fn malformed_task_is_rejected_before_database_access() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
        .expect("lazy pool must be constructible");
    let signer_result = CrlSignerResult::new(
        &"0".repeat(64),
        &"1".repeat(64),
        &"2".repeat(64),
        0,
        keylo::private_ca_crl_artifact::CrlArtifactMetadata {
            issuer: "issuer".to_owned(),
            this_update: 0,
            next_update: None,
        },
    )
    .expect("test signer result must validate");
    let error = prepare_private_ca_crl_refresh_artifact(
        &pool,
        &serde_json::json!({"unexpected": true}),
        &[1],
        &[1],
        &signer_result,
    )
    .await
    .expect_err("malformed task must fail before database access");
    assert_eq!(
        error.code(),
        keylo::private_ca_crl_scheduler::PRIVATE_CA_CRL_METADATA_INVALID
    );
    assert!(matches!(
        error,
        PrivateCaCrlRefreshExecutionPreparationError::MetadataInvalid
    ));
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn refresh_preparation_revalidates_snapshot_and_binds_signed_artifact() -> anyhow::Result<()>
{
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
        .context("certificate must be revoked")?;

        let snapshot = db::list_certificate_revocation_list_snapshot(&pool, &domain_id).await?;
        let input = build_private_ca_crl_refresh_task_input(&snapshot)?;
        let artifact = verify_private_ca_crl_artifact_with_issuer(
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
        )?;
        let signer_result = CrlSignerResult::new(
            artifact.artifact_sha256(),
            artifact.snapshot_sha256(),
            &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
            artifact.snapshot_entry_count(),
            artifact.metadata().clone(),
        )?;
        let prepared = prepare_private_ca_crl_refresh_artifact(
            &pool,
            &input,
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer_result,
        )
        .await?;
        assert_eq!(prepared.snapshot(), &snapshot);
        assert_eq!(prepared.artifact(), &artifact);

        let mut stale_input = input.clone();
        stale_input["snapshot_sha256"] = serde_json::json!("b".repeat(64));
        let stale = prepare_private_ca_crl_refresh_artifact(
            &pool,
            &stale_input,
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer_result,
        )
        .await
        .expect_err("changed snapshot fingerprint must be stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);
        assert!(matches!(
            stale,
            PrivateCaCrlRefreshExecutionPreparationError::Stale
        ));

        let wrong_signer_result = CrlSignerResult::new(
            &"0".repeat(64),
            signer_result.snapshot_sha256(),
            signer_result.issuer_certificate_sha256(),
            signer_result.snapshot_entry_count(),
            signer_result.metadata().clone(),
        )?;
        let mismatch = prepare_private_ca_crl_refresh_artifact(
            &pool,
            &input,
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &wrong_signer_result,
        )
        .await
        .expect_err("signer digest mismatch must fail closed");
        assert_eq!(
            mismatch.code(),
            keylo::private_ca_crl_signer::PRIVATE_CA_CRL_SIGNER_ARTIFACT_DIGEST_MISMATCH
        );

        let mut tampered_der = SIGNED_CRL_DER.to_vec();
        *tampered_der
            .last_mut()
            .expect("fixture must contain signature") ^= 1;
        let tampered = prepare_private_ca_crl_refresh_artifact(
            &pool,
            &input,
            &tampered_der,
            SIGNED_CRL_ISSUER_DER,
            &signer_result,
        )
        .await
        .expect_err("tampered CRL signature must fail closed");
        assert_eq!(
            tampered.code(),
            keylo::private_ca_crl_artifact::PRIVATE_CA_CRL_ARTIFACT_SIGNATURE_INVALID
        );

        sqlx::query("UPDATE trust_domains SET status = 'disabled' WHERE id = $1")
            .bind(&domain_id)
            .execute(&pool)
            .await?;
        let disabled = prepare_private_ca_crl_refresh_artifact(
            &pool,
            &input,
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer_result,
        )
        .await
        .expect_err("disabled trust domain must be stale");
        assert_eq!(disabled.to_string(), PRIVATE_CA_CRL_TASK_STALE);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

async fn ca_context(pool: &sqlx::PgPool, suffix: &str) -> anyhow::Result<(String, String, String)> {
    let tenant_id = format!("crl-execution-tenant-{suffix}");
    let organization_id = format!("crl-execution-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("CRL execution tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("CRL execution organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("crl-execution-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "crl-execution-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("CRL execution profile must exist")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "crl-execution-synthetic",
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
    let subject = format!("spiffe://{suffix}.test/workload/crl-execution");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("crl-execution-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("crl-execution-order-{suffix}"),
        },
    )
    .await?;
    let as_of = fixed_time("2026-12-25T17:30:00");
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: "01",
            certificate_sha256: &hex::encode(Sha256::digest(
                format!("crl-execution-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after: as_of + Duration::hours(1),
        },
    )
    .await
}
