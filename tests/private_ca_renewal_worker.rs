//! Persistent scheduler worker acceptance for certificate renewal tasks.
//!
//! The ignored test uses PostgreSQL 17 and proves that the dedicated worker
//! filters by task type, claims/fences one renewal task, and persists only the
//! public metadata result.

use anyhow::Context;
use chrono::{Duration, NaiveDateTime};
use keylo::{
    db,
    models::{EnqueueSchedulerTaskRequest, IssuedCertificate},
    private_ca_renewal_scheduler::enqueue_certificate_renewal_task,
    private_ca_renewal_worker::{build_renewal_issued_result, run_private_ca_renewal_once},
    scheduler_runtime::WorkerOutcome,
    scheduler_worker::SchedulerWorker,
};
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[path = "support/private_ca_renewal.rs"]
mod private_ca_renewal_support;

use private_ca_renewal_support::{drop_database, fixed_time, fresh_database, revalidation_context};

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn renewal_worker_claims_only_renewal_and_persists_public_result() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let issued = revalidation_context(
            &pool,
            &format!("worker-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        let candidate = db::list_certificates_due_for_renewal(&pool, as_of, Duration::hours(1), 10)
            .await?
            .into_iter()
            .find(|candidate| candidate.id == issued.id)
            .context("renewal candidate must exist")?;

        let other = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "third-party-user-import".to_owned(),
                input: json!({"provider":"worker-test","users":[]}),
                idempotency_key: Some("worker-other-task".to_owned()),
            },
            "renewal-worker-test",
        )
        .await?;
        let renewal =
            enqueue_certificate_renewal_task(&pool, &candidate, "renewal-worker-test").await?;

        let worker = SchedulerWorker::new(pool.clone(), "renewal-worker", 1, 30)?;
        let report = run_private_ca_renewal_once(&worker, &pool, as_of)
            .await?
            .context("renewal worker must claim one task")?;
        assert_eq!(report.task_id, renewal.task.id);
        assert_eq!(report.attempt, 1);
        assert!(report.persisted);
        assert!(!report.requeued);
        assert_eq!(report.outcome, WorkerOutcome::Succeeded);
        worker.shutdown(std::time::Duration::from_secs(1)).await;

        let renewal_state = read_task_state(&pool, &renewal.task.id).await?;
        assert_eq!(renewal_state.0, "succeeded");
        assert_eq!(renewal_state.1, 1);
        let result = renewal_state.2.context("renewal result must be stored")?;
        let keys = result
            .as_object()
            .context("renewal result must be an object")?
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
        assert!(!result.to_string().contains("private_key"));

        let other_state = read_task_state(&pool, &other.task.id).await?;
        assert_eq!(other_state.0, "queued");
        assert_eq!(other_state.1, 0);
        let claim = read_claim(&pool, &renewal.task.id).await?;
        assert_eq!(claim.0, "renewal-worker");
        assert_eq!(claim.1, 1);
        assert_eq!(claim.2, "succeeded");
        assert_eq!(claim.3, 1);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[test]
fn renewal_worker_result_contains_only_public_certificate_metadata() {
    let certificate = IssuedCertificate {
        id: "certificate-1".to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        order_id: "order-1".to_owned(),
        trust_domain_id: "trust-domain-1".to_owned(),
        profile_id: "profile-1".to_owned(),
        serial_number: "serial-1".to_owned(),
        certificate_sha256: "a".repeat(64),
        subject: "spiffe://example.test/workload/renewal".to_owned(),
        status: "issued".to_owned(),
        not_before: NaiveDateTime::parse_from_str("2026-12-25T17:30:00", "%Y-%m-%dT%H:%M:%S")
            .expect("test timestamp must parse"),
        not_after: NaiveDateTime::parse_from_str("2027-12-25T17:30:00", "%Y-%m-%dT%H:%M:%S")
            .expect("test timestamp must parse"),
        created_at: NaiveDateTime::parse_from_str("2026-12-25T17:30:00", "%Y-%m-%dT%H:%M:%S")
            .expect("test timestamp must parse"),
        updated_at: NaiveDateTime::parse_from_str("2026-12-25T17:30:00", "%Y-%m-%dT%H:%M:%S")
            .expect("test timestamp must parse"),
    };

    let result = build_renewal_issued_result(&certificate);
    let object = result
        .as_object()
        .expect("renewal result must be a JSON object");
    let keys = object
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
    assert_eq!(object["certificate_id"], "certificate-1");
    assert_eq!(object["status"], "issued");
    assert!(!result.to_string().contains("private_key"));
    assert!(!result.to_string().contains("csr"));
}

async fn read_task_state(
    pool: &PgPool,
    task_id: &str,
) -> anyhow::Result<(String, i32, Option<serde_json::Value>)> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let row = sqlx::query("SELECT status, attempts, result FROM scheduler_tasks WHERE id = $1")
        .bind(task_id)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok((
        row.try_get("status")?,
        row.try_get("attempts")?,
        row.try_get("result")?,
    ))
}

async fn read_claim(pool: &PgPool, task_id: &str) -> anyhow::Result<(String, i64, String, i32)> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let row = sqlx::query(
        "SELECT worker_id, fencing_token, state, attempt
         FROM scheduler_claims WHERE task_id = $1",
    )
    .bind(task_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok((
        row.try_get("worker_id")?,
        row.try_get("fencing_token")?,
        row.try_get("state")?,
        row.try_get("attempt")?,
    ))
}
