//! Renewal task construction and scheduler enqueue acceptance.
//!
//! The ignored test uses a disposable PostgreSQL 17 database. It only writes
//! scheduler metadata and never starts a worker or contacts a CA.

use anyhow::Context;
use chrono::{Duration, NaiveDateTime};
use keylo::models::{
    CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
    CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
};
use keylo::{
    db,
    models::{CertificateRenewalCandidate, EnqueueSchedulerTaskRequest},
    private_ca_renewal_scheduler::{
        build_certificate_renewal_task_input, certificate_renewal_idempotency_key,
        enqueue_certificate_renewal_task, enqueue_due_certificate_renewal_tasks,
        parse_certificate_renewal_task_input, prepare_certificate_renewal_task,
        revalidate_certificate_renewal_task, CertificateRenewalTaskMetadata,
        PRIVATE_CA_RENEWAL_METADATA_INVALID, PRIVATE_CA_RENEWAL_TASK_STALE,
        PRIVATE_CA_RENEWAL_TASK_TYPE,
    },
};
use serde_json::json;
use sha2::Digest;
use sqlx::PgPool;
use uuid::Uuid;

fn candidate(subject: &str) -> CertificateRenewalCandidate {
    CertificateRenewalCandidate {
        id: "certificate-1".to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        order_id: "order-1".to_owned(),
        trust_domain_id: "domain-1".to_owned(),
        profile_id: "profile-1".to_owned(),
        serial_number: "serial-1".to_owned(),
        certificate_sha256: "a".repeat(64),
        subject: subject.to_owned(),
        not_before: NaiveDateTime::parse_from_str("2026-12-25T17:00:00", "%Y-%m-%dT%H:%M:%S")
            .expect("fixed not_before is valid"),
        not_after: NaiveDateTime::parse_from_str("2026-12-25T18:00:00", "%Y-%m-%dT%H:%M:%S")
            .expect("fixed not_after is valid"),
    }
}

#[test]
fn renewal_input_is_exact_metadata_and_key_is_stable() {
    let candidate = candidate("spiffe://example.test/workload/one");
    let input = build_certificate_renewal_task_input(&candidate);
    assert_eq!(
        input,
        json!({
            "certificate_id": "certificate-1",
            "order_id": "order-1",
            "profile_id": "profile-1",
            "trust_domain_id": "domain-1",
            "tenant_id": "tenant-1",
            "organization_id": "organization-1",
            "subject": "spiffe://example.test/workload/one",
            "serial_number": "serial-1",
            "certificate_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "not_after": "2026-12-25T18:00:00"
        })
    );
    assert_eq!(
        certificate_renewal_idempotency_key(&candidate),
        "private-ca-renewal:certificate-1:2026-12-25T18:00:00"
    );
    assert_eq!(
        input.as_object().expect("input must be an object").len(),
        10
    );
    let fields = input.as_object().expect("input must be an object");
    for forbidden in ["pem", "der", "csr", "private_key", "signer_credentials"] {
        assert!(!fields.contains_key(forbidden));
    }
}

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_private_ca_renewal_")
        .expect("only generated renewal databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_private_ca_renewal_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok((
        maintenance_url,
        database_name,
        db::init_db_pool(&database_url).await?,
    ))
}

async fn drop_database(maintenance_url: &str, database_name: &str) -> anyhow::Result<()> {
    assert_generated_database_name(database_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

fn fixed_time(value: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S")
        .expect("fixed acceptance timestamp must parse")
}

async fn revalidation_context(
    pool: &PgPool,
    suffix: &str,
    as_of: NaiveDateTime,
    not_after: NaiveDateTime,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let tenant_id = format!("renewal-live-tenant-{suffix}");
    let organization_id = format!("renewal-live-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Renewal live revalidation tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Renewal live revalidation organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("renewal-live-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "renewal-live-profile",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .expect("profile must exist");
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "renewal-live-provider",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let subject = format!("spiffe://{suffix}.test/workload/renewal");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: &subject,
            idempotency_key: &format!("renewal-live-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(sha2::Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("renewal-live-order-{suffix}"),
        },
    )
    .await?;
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("renewal-live-serial-{suffix}"),
            certificate_sha256: &hex::encode(sha2::Sha256::digest(
                format!("renewal-live-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after,
        },
    )
    .await
}

fn renewal_metadata(
    certificate: &keylo::models::IssuedCertificate,
) -> CertificateRenewalTaskMetadata {
    parse_certificate_renewal_task_input(&json!({
        "certificate_id": certificate.id,
        "order_id": certificate.order_id,
        "profile_id": certificate.profile_id,
        "trust_domain_id": certificate.trust_domain_id,
        "tenant_id": certificate.tenant_id,
        "organization_id": certificate.organization_id,
        "subject": certificate.subject,
        "serial_number": certificate.serial_number,
        "certificate_sha256": certificate.certificate_sha256,
        "not_after": certificate.not_after.format("%Y-%m-%dT%H:%M:%S%.f").to_string(),
    }))
    .expect("issued certificate metadata must pass task preflight")
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal scheduler acceptance step"]
async fn renewal_enqueue_is_idempotent_and_fail_closed() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261225180000_add_certificate_renewal_scheduler_task.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("renewal catalog migration must be safe to replay")?;

        let first_candidate = candidate("spiffe://example.test/workload/one");
        let first =
            enqueue_certificate_renewal_task(&pool, &first_candidate, "renewal-test").await?;
        assert!(!first.idempotent);
        let second =
            enqueue_certificate_renewal_task(&pool, &first_candidate, "renewal-test").await?;
        assert!(second.idempotent);
        assert_eq!(first.task.id, second.task.id);
        let stored_input: serde_json::Value =
            sqlx::query_scalar("SELECT input FROM scheduler_tasks WHERE id = $1")
                .bind(&first.task.id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            stored_input,
            build_certificate_renewal_task_input(&first_candidate)
        );

        let mut changed_candidate = first_candidate.clone();
        changed_candidate.subject = "spiffe://example.test/workload/two".to_owned();
        let conflict = enqueue_certificate_renewal_task(&pool, &changed_candidate, "renewal-test")
            .await
            .expect_err("same certificate window with changed metadata must conflict");
        assert_eq!(conflict.to_string(), "scheduler_idempotency_conflict");

        let unknown = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "private-ca-unknown-task".to_owned(),
                input: json!({"certificate_id": "certificate-1"}),
                idempotency_key: Some("unknown-renewal".to_owned()),
            },
            "renewal-test",
        )
        .await
        .expect_err("unknown task type must fail closed");
        assert_eq!(unknown.to_string(), "scheduler_task_unknown");

        let mut transaction = pool.begin().await?;
        db::set_global_scope(&mut transaction).await?;
        sqlx::query(
            "UPDATE scheduler_task_catalog SET enabled = FALSE
             WHERE task_type = $1",
        )
        .bind(PRIVATE_CA_RENEWAL_TASK_TYPE)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let disabled = enqueue_certificate_renewal_task(&pool, &first_candidate, "renewal-test")
            .await
            .expect_err("disabled task type must fail closed");
        assert_eq!(disabled.to_string(), "scheduler_task_disabled");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal scheduler acceptance step"]
async fn renewal_task_revalidation_accepts_exact_metadata_and_rejects_stale_rows(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let exact = revalidation_context(
            &pool,
            &format!("exact-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        let exact_metadata = renewal_metadata(&exact);
        let fresh = revalidate_certificate_renewal_task(&pool, &exact_metadata, as_of).await?;
        assert_eq!(fresh.id, exact.id);
        assert_eq!(fresh.order_id, exact.order_id);
        assert_eq!(fresh.not_after, exact.not_after);

        let revoked = revalidation_context(
            &pool,
            &format!("revoked-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &revoked.id,
                reason: "renewal live revalidation",
            },
        )
        .await?
        .expect("revocation must be recorded");
        let revoked_error =
            revalidate_certificate_renewal_task(&pool, &renewal_metadata(&revoked), as_of)
                .await
                .expect_err("revoked certificate must be stale");
        assert_eq!(revoked_error.to_string(), PRIVATE_CA_RENEWAL_TASK_STALE);

        let expired = revalidation_context(
            &pool,
            &format!("expired-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:29:59"),
        )
        .await?;
        let expired_error =
            revalidate_certificate_renewal_task(&pool, &renewal_metadata(&expired), as_of)
                .await
                .expect_err("expired certificate must be stale");
        assert_eq!(expired_error.to_string(), PRIVATE_CA_RENEWAL_TASK_STALE);

        let superseded = revalidation_context(
            &pool,
            &format!("superseded-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        sqlx::query("UPDATE issued_certificates SET status = 'superseded' WHERE id = $1")
            .bind(&superseded.id)
            .execute(&pool)
            .await?;
        let superseded_error =
            revalidate_certificate_renewal_task(&pool, &renewal_metadata(&superseded), as_of)
                .await
                .expect_err("superseded certificate must be stale");
        assert_eq!(superseded_error.to_string(), PRIVATE_CA_RENEWAL_TASK_STALE);

        let mut mismatched_metadata = exact_metadata;
        mismatched_metadata.subject.push_str("/stale");
        let mismatch_error =
            revalidate_certificate_renewal_task(&pool, &mismatched_metadata, as_of)
                .await
                .expect_err("changed task metadata must be stale");
        assert_eq!(mismatch_error.to_string(), PRIVATE_CA_RENEWAL_TASK_STALE);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal scheduler acceptance step"]
async fn renewal_task_prepare_classifies_metadata_and_live_state() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let issued = revalidation_context(
            &pool,
            &format!("prepare-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        let metadata = renewal_metadata(&issued);
        let input = serde_json::to_value(&metadata)?;

        let candidate = prepare_certificate_renewal_task(&pool, &input, as_of).await?;
        assert_eq!(candidate.id, issued.id);
        assert_eq!(candidate.order_id, issued.order_id);
        assert_eq!(candidate.not_after, issued.not_after);

        let mut invalid_input = input.clone();
        invalid_input["certificate_sha256"] = json!("g".repeat(64));
        let invalid = prepare_certificate_renewal_task(&pool, &invalid_input, as_of)
            .await
            .expect_err("malformed task metadata must fail before live revalidation");
        assert_eq!(invalid.to_string(), PRIVATE_CA_RENEWAL_METADATA_INVALID);
        assert!(!invalid.is_retryable());

        let mut stale_input = input;
        stale_input["subject"] = json!(format!("{}/stale", issued.subject));
        let stale = prepare_certificate_renewal_task(&pool, &stale_input, as_of)
            .await
            .expect_err("changed task metadata must be classified as stale");
        assert_eq!(stale.to_string(), PRIVATE_CA_RENEWAL_TASK_STALE);
        assert!(!stale.is_retryable());
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal scheduler acceptance step"]
async fn due_renewal_batch_enqueues_only_eligible_candidates_in_order_and_is_idempotent(
) -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let first = revalidation_context(
            &pool,
            &format!("batch-first-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:40:00"),
        )
        .await?;
        let second = revalidation_context(
            &pool,
            &format!("batch-second-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:50:00"),
        )
        .await?;
        let outside_window = revalidation_context(
            &pool,
            &format!("batch-outside-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:31:00"),
        )
        .await?;
        let expired = revalidation_context(
            &pool,
            &format!("batch-expired-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:29:59"),
        )
        .await?;
        let revoked = revalidation_context(
            &pool,
            &format!("batch-revoked-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:55:00"),
        )
        .await?;
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &revoked.id,
                reason: "batch renewal acceptance",
            },
        )
        .await?
        .expect("revocation must be recorded");
        let superseded = revalidation_context(
            &pool,
            &format!("batch-superseded-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        sqlx::query("UPDATE issued_certificates SET status = 'superseded' WHERE id = $1")
            .bind(&superseded.id)
            .execute(&pool)
            .await?;

        let report = enqueue_due_certificate_renewal_tasks(
            &pool,
            as_of,
            Duration::hours(1),
            10,
            "renewal-batch-test",
        )
        .await?;
        assert_eq!(report.requested_limit, 10);
        assert_eq!(report.selected, 2);
        assert_eq!(report.created, 2);
        assert_eq!(report.idempotent, 0);
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.results[0].candidate.id, first.id);
        assert_eq!(report.results[1].candidate.id, second.id);
        assert!(report.results.iter().all(|item| matches!(
            item.disposition,
            keylo::private_ca_renewal_scheduler::CertificateRenewalTaskEnqueueDisposition::Created
        )));

        let task_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM scheduler_tasks
             WHERE task_type = $1",
        )
        .bind(PRIVATE_CA_RENEWAL_TASK_TYPE)
        .fetch_one(&pool)
        .await?;
        assert_eq!(task_count, 2);
        for excluded in [&outside_window.id, &expired.id, &revoked.id, &superseded.id] {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scheduler_tasks
                 WHERE task_type = $1 AND input ->> 'certificate_id' = $2",
            )
            .bind(PRIVATE_CA_RENEWAL_TASK_TYPE)
            .bind(excluded)
            .fetch_one(&pool)
            .await?;
            assert_eq!(count, 0, "ineligible certificate must not be enqueued");
        }

        let repeated = enqueue_due_certificate_renewal_tasks(
            &pool,
            as_of,
            Duration::hours(1),
            10,
            "renewal-batch-test",
        )
        .await?;
        assert_eq!(repeated.selected, 2);
        assert_eq!(repeated.created, 0);
        assert_eq!(repeated.idempotent, 2);
        assert!(repeated.results.iter().all(|item| matches!(
            item.disposition,
            keylo::private_ca_renewal_scheduler::CertificateRenewalTaskEnqueueDisposition::Idempotent
        )));

        let limited = enqueue_due_certificate_renewal_tasks(
            &pool,
            as_of,
            Duration::hours(1),
            1,
            "renewal-batch-test",
        )
        .await?;
        assert_eq!(limited.selected, 1);
        assert_eq!(limited.results[0].candidate.id, first.id);
        assert_eq!(limited.created, 0);
        assert_eq!(limited.idempotent, 1);

        let invalid_window = enqueue_due_certificate_renewal_tasks(
            &pool,
            as_of,
            -Duration::seconds(1),
            10,
            "renewal-batch-test",
        )
        .await
        .expect_err("negative renewal window must fail closed");
        assert_eq!(invalid_window.code(), "private_ca_renewal_window_invalid");
        let invalid_limit = enqueue_due_certificate_renewal_tasks(
            &pool,
            as_of,
            Duration::hours(1),
            0,
            "renewal-batch-test",
        )
        .await
        .expect_err("zero renewal limit must fail closed");
        assert_eq!(invalid_limit.code(), "private_ca_renewal_limit_invalid");
        let invalid_actor = enqueue_due_certificate_renewal_tasks(
            &pool,
            as_of,
            Duration::hours(1),
            10,
            " \t ",
        )
        .await
        .expect_err("empty actor must fail closed");
        assert_eq!(
            invalid_actor.code(),
            keylo::private_ca_renewal_scheduler::PRIVATE_CA_RENEWAL_ACTOR_INVALID
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
