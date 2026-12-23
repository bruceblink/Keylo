//! Certificate renewal executor adapter acceptance.
//!
//! The adapter only revalidates metadata and returns a public candidate
//! result. It does not mutate scheduler state or execute a signer.

use anyhow::Context;
use chrono::Duration;
use keylo::{
    db,
    models::{CertificateRenewalCandidate, SchedulerTaskExecution},
    private_ca_renewal_executor::{
        build_private_ca_renewal_result, execute_private_ca_renewal_task,
        PrivateCaRenewalExecutorError,
    },
    private_ca_renewal_scheduler::{
        build_certificate_renewal_task_input, PRIVATE_CA_RENEWAL_TASK_STALE,
        PRIVATE_CA_RENEWAL_TASK_TYPE,
    },
};
use serde_json::json;
use uuid::Uuid;

#[path = "support/private_ca_renewal.rs"]
mod private_ca_renewal_support;

use private_ca_renewal_support::{drop_database, fixed_time, fresh_database, revalidation_context};

fn candidate() -> CertificateRenewalCandidate {
    CertificateRenewalCandidate {
        id: "certificate-1".to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        order_id: "order-1".to_owned(),
        trust_domain_id: "domain-1".to_owned(),
        profile_id: "profile-1".to_owned(),
        serial_number: "serial-1".to_owned(),
        certificate_sha256: "a".repeat(64),
        subject: "spiffe://example.test/workload/renewal".to_owned(),
        not_before: fixed_time("2026-12-25T17:00:00"),
        not_after: fixed_time("2026-12-25T18:00:00"),
    }
}

fn task(input: serde_json::Value) -> SchedulerTaskExecution {
    SchedulerTaskExecution {
        id: "renewal-executor-task".to_owned(),
        task_type: PRIVATE_CA_RENEWAL_TASK_TYPE.to_owned(),
        task_version: 1,
        input,
        status: "running".to_owned(),
        attempts: 1,
        idempotency_key: Some("renewal-executor-key".to_owned()),
        retry_limit: 3,
        timeout_seconds: 60,
        cancellation_policy: "cooperative".to_owned(),
    }
}

#[test]
fn renewal_executor_result_contains_only_public_metadata() {
    let result = build_private_ca_renewal_result(&candidate());
    let keys = result
        .as_object()
        .expect("renewal result must be an object")
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        keys,
        [
            "certificate_id",
            "tenant_id",
            "organization_id",
            "order_id",
            "trust_domain_id",
            "profile_id",
            "serial_number",
            "certificate_sha256",
            "subject",
            "status",
            "not_before",
            "not_after",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
    for forbidden in ["der", "pem", "csr", "private_key", "signer_payload"] {
        assert!(!result.as_object().unwrap().contains_key(forbidden));
    }
}

#[tokio::test]
async fn wrong_task_type_and_malformed_input_are_permanent() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
        .expect("lazy pool must be constructible");
    let wrong_type = SchedulerTaskExecution {
        task_type: "other-task".to_owned(),
        ..task(json!({}))
    };
    let error =
        execute_private_ca_renewal_task(&pool, &wrong_type, fixed_time("2026-12-25T17:30:00"))
            .await
            .expect_err("wrong task type must fail before database access");
    assert_eq!(
        error.code(),
        keylo::private_ca_renewal_executor::PRIVATE_CA_RENEWAL_EXECUTOR_TASK_TYPE_INVALID
    );
    assert!(!error.is_retryable());

    let error = execute_private_ca_renewal_task(
        &pool,
        &task(json!({"unexpected": true})),
        fixed_time("2026-12-25T17:30:00"),
    )
    .await
    .expect_err("malformed task must fail before database access");
    assert_eq!(
        error.code(),
        keylo::private_ca_renewal_scheduler::PRIVATE_CA_RENEWAL_METADATA_INVALID
    );
    assert!(matches!(
        error,
        PrivateCaRenewalExecutorError::MetadataInvalid
    ));
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn renewal_executor_revalidates_without_scheduler_writes() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let issued = revalidation_context(
            &pool,
            &format!("executor-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        let candidates =
            db::list_certificates_due_for_renewal(&pool, as_of, Duration::hours(1), 10).await?;
        let candidate = candidates.first().context("renewal candidate must exist")?;
        let input = build_certificate_renewal_task_input(candidate);
        let before_tasks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_tasks")
            .fetch_one(&pool)
            .await?;
        let before_claims: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_claims")
            .fetch_one(&pool)
            .await?;

        let result = execute_private_ca_renewal_task(&pool, &task(input.clone()), as_of).await?;
        assert_eq!(result["certificate_id"], issued.id);
        assert_eq!(result["not_after"], "2026-12-25T18:00:00");

        let mut stale_input = input.clone();
        stale_input["subject"] = json!("spiffe://stale.example.test/workload/renewal");
        let stale = execute_private_ca_renewal_task(&pool, &task(stale_input), as_of)
            .await
            .expect_err("changed metadata must be stale");
        assert_eq!(stale.code(), PRIVATE_CA_RENEWAL_TASK_STALE);
        assert!(!stale.is_retryable());

        let expired = execute_private_ca_renewal_task(
            &pool,
            &task(input.clone()),
            fixed_time("2026-12-25T19:00:00"),
        )
        .await
        .expect_err("expired certificate must be stale");
        assert_eq!(expired.code(), PRIVATE_CA_RENEWAL_TASK_STALE);

        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &issued.id,
                reason: "keyCompromise",
            },
        )
        .await?
        .context("renewal certificate must be revoked")?;
        let revoked = execute_private_ca_renewal_task(&pool, &task(input), as_of)
            .await
            .expect_err("revoked certificate must be stale");
        assert_eq!(revoked.code(), PRIVATE_CA_RENEWAL_TASK_STALE);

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
