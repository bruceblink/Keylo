//! CRL refresh executor adapter acceptance.
//!
//! The adapter only prepares a verified public artifact and returns metadata.
//! It does not mutate scheduler state or execute a signer.

use anyhow::Context;
use chrono::Duration;
use keylo::{
    db,
    models::{
        CertificateRevocationListEntry, CertificateRevocationListSnapshot,
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
        SchedulerTaskExecution,
    },
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_freshness::CrlFreshnessPolicy,
    private_ca_crl_refresh_executor::{
        build_private_ca_crl_refresh_result, execute_private_ca_crl_refresh_task,
        execute_private_ca_crl_refresh_task_with_freshness, PrivateCaCrlRefreshExecutorError,
    },
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
        PRIVATE_CA_CRL_TASK_STALE,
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

fn snapshot_with_serial() -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "crl-domain".to_owned(),
        "crl.example.test".to_owned(),
        Some("crl-tenant".to_owned()),
        Some("crl-organization".to_owned()),
        vec![CertificateRevocationListEntry {
            id: "revocation-1".to_owned(),
            tenant_id: Some("crl-tenant".to_owned()),
            organization_id: Some("crl-organization".to_owned()),
            trust_domain_id: "crl-domain".to_owned(),
            trust_domain: "crl.example.test".to_owned(),
            certificate_id: "certificate-1".to_owned(),
            serial_number: "01".to_owned(),
            certificate_sha256: "a".repeat(64),
            revoked_at: fixed_time("2026-12-20T00:00:00"),
            reason: "keyCompromise".to_owned(),
        }],
    )
}

fn signer_result(snapshot: &CertificateRevocationListSnapshot) -> CrlSignerResult {
    let artifact =
        verify_private_ca_crl_artifact_with_issuer(SIGNED_CRL_DER, SIGNED_CRL_ISSUER_DER, snapshot)
            .expect("signed fixture must verify");
    CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )
    .expect("artifact metadata must form signer result")
}

fn task(input: serde_json::Value) -> SchedulerTaskExecution {
    SchedulerTaskExecution {
        id: "crl-executor-task".to_owned(),
        task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
        task_version: 1,
        input,
        status: "running".to_owned(),
        attempts: 1,
        idempotency_key: Some("crl-executor-key".to_owned()),
        retry_limit: 3,
        timeout_seconds: 60,
        cancellation_policy: "cooperative".to_owned(),
    }
}

#[test]
fn executor_result_contains_only_public_metadata() {
    let snapshot = snapshot_with_serial();
    let signer = signer_result(&snapshot);
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        &snapshot,
    )
    .expect("signed fixture must verify");
    let result = build_private_ca_crl_refresh_result(&artifact, &signer);
    let keys = result
        .as_object()
        .expect("executor result must be an object")
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        keys,
        [
            "artifact_sha256",
            "snapshot_sha256",
            "issuer_certificate_sha256",
            "revoked_entry_count",
            "issuer",
            "this_update",
            "next_update",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
    for forbidden in ["der", "pem", "csr", "private_key", "signing_material"] {
        assert!(!result.as_object().unwrap().contains_key(forbidden));
    }
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn executor_prepares_verified_result_without_scheduler_writes() -> anyhow::Result<()> {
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
        let signer = signer_result_for_fixture(&snapshot)?;
        let before_tasks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_tasks")
            .fetch_one(&pool)
            .await?;
        let before_claims: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_claims")
            .fetch_one(&pool)
            .await?;

        let result = execute_private_ca_crl_refresh_task(
            &pool,
            &task(input.clone()),
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer,
        )
        .await
        .expect("matching task must prepare a public result");
        assert_eq!(result["revoked_entry_count"], 1);
        assert_eq!(result["artifact_sha256"], signer.artifact_sha256());
        assert_eq!(result["snapshot_sha256"], signer.snapshot_sha256());

        let freshness_result = execute_private_ca_crl_refresh_task_with_freshness(
            &pool,
            &task(input.clone()),
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer,
            signer.metadata().this_update,
            CrlFreshnessPolicy::new(1, i64::MAX)?,
        )
        .await
        .expect("current CRL must satisfy freshness policy");
        assert_eq!(
            freshness_result["artifact_sha256"],
            signer.artifact_sha256()
        );

        let invalid_policy = execute_private_ca_crl_refresh_task_with_freshness(
            &pool,
            &task(input.clone()),
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer,
            signer.metadata().this_update,
            CrlFreshnessPolicy {
                max_staleness_seconds: 0,
                max_lifetime_seconds: 1,
            },
        )
        .await
        .expect_err("invalid freshness policy must fail closed");
        assert_eq!(
            invalid_policy.code(),
            keylo::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_POLICY_INVALID
        );
        assert!(!invalid_policy.is_retryable());

        let mut stale_input = input.clone();
        stale_input["snapshot_sha256"] = serde_json::json!("b".repeat(64));
        let stale = execute_private_ca_crl_refresh_task(
            &pool,
            &task(stale_input),
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer,
        )
        .await
        .expect_err("stale task must fail permanently");
        assert_eq!(stale.code(), PRIVATE_CA_CRL_TASK_STALE);
        assert!(!stale.is_retryable());
        assert!(matches!(stale, PrivateCaCrlRefreshExecutorError::Stale));

        let wrong_signer = CrlSignerResult::new(
            &"0".repeat(64),
            signer.snapshot_sha256(),
            signer.issuer_certificate_sha256(),
            signer.snapshot_entry_count(),
            signer.metadata().clone(),
        )?;
        let mismatch = execute_private_ca_crl_refresh_task(
            &pool,
            &task(input.clone()),
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &wrong_signer,
        )
        .await
        .expect_err("signer mismatch must fail permanently");
        assert_eq!(
            mismatch.code(),
            keylo::private_ca_crl_signer::PRIVATE_CA_CRL_SIGNER_ARTIFACT_DIGEST_MISMATCH
        );
        assert!(!mismatch.is_retryable());

        sqlx::query("UPDATE trust_domains SET status = 'disabled' WHERE id = $1")
            .bind(&domain_id)
            .execute(&pool)
            .await?;
        let disabled = execute_private_ca_crl_refresh_task(
            &pool,
            &task(input),
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &signer,
        )
        .await
        .expect_err("disabled domain must be stale");
        assert_eq!(disabled.code(), PRIVATE_CA_CRL_TASK_STALE);

        let after_tasks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_tasks")
            .fetch_one(&pool)
            .await?;
        let after_claims: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_claims")
            .fetch_one(&pool)
            .await?;
        assert_eq!(after_tasks, before_tasks);
        assert_eq!(after_claims, before_claims);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

fn signer_result_for_fixture(
    snapshot: &CertificateRevocationListSnapshot,
) -> anyhow::Result<CrlSignerResult> {
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        snapshot,
    )?;
    Ok(CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )?)
}

async fn ca_context(pool: &sqlx::PgPool, suffix: &str) -> anyhow::Result<(String, String, String)> {
    let tenant_id = format!("crl-executor-tenant-{suffix}");
    let organization_id = format!("crl-executor-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("CRL executor tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("CRL executor organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("crl-executor-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "crl-executor-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("CRL executor profile must exist")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "crl-executor-synthetic",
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
    let subject = format!("spiffe://{suffix}.test/workload/crl-executor");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("crl-executor-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("crl-executor-order-{suffix}"),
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
                format!("crl-executor-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after: as_of + Duration::hours(1),
        },
    )
    .await
}
