//! Renewal task construction and scheduler enqueue acceptance.
//!
//! The ignored test uses a disposable PostgreSQL 17 database. It only writes
//! scheduler metadata and never starts a worker or contacts a CA.

use anyhow::Context;
use chrono::NaiveDateTime;
use keylo::{
    db,
    models::{CertificateRenewalCandidate, EnqueueSchedulerTaskRequest},
    private_ca_renewal_scheduler::{
        build_certificate_renewal_task_input, certificate_renewal_idempotency_key,
        enqueue_certificate_renewal_task, PRIVATE_CA_RENEWAL_TASK_TYPE,
    },
};
use serde_json::json;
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
