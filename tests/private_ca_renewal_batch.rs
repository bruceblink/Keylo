//! T5.7/T5.8 due certificate renewal batch enqueue acceptance.
//!
//! The ignored test uses a disposable PostgreSQL 17 database. It only writes
//! scheduler metadata and never starts a worker or contacts a CA.

use chrono::Duration;
use keylo::{
    db,
    private_ca_renewal_scheduler::{
        enqueue_due_certificate_renewal_tasks, CertificateRenewalTaskEnqueueDisposition,
        CertificateRenewalTaskEnqueueReport, PRIVATE_CA_RENEWAL_ACTOR_INVALID,
        PRIVATE_CA_RENEWAL_TASK_TYPE,
    },
};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Barrier;
use uuid::Uuid;

#[path = "support/private_ca_renewal.rs"]
mod private_ca_renewal_support;

use private_ca_renewal_support::{drop_database, fixed_time, fresh_database, revalidation_context};

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal batch acceptance step"]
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
            CertificateRenewalTaskEnqueueDisposition::Created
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
            CertificateRenewalTaskEnqueueDisposition::Idempotent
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
        let invalid_actor =
            enqueue_due_certificate_renewal_tasks(&pool, as_of, Duration::hours(1), 10, " \t ")
                .await
                .expect_err("empty actor must fail closed");
        assert_eq!(invalid_actor.code(), PRIVATE_CA_RENEWAL_ACTOR_INVALID);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

async fn run_concurrent_renewal_producers(
    pool: &sqlx::PgPool,
    as_of: chrono::NaiveDateTime,
    renew_before: Duration,
) -> anyhow::Result<(
    CertificateRenewalTaskEnqueueReport,
    CertificateRenewalTaskEnqueueReport,
)> {
    let start = Arc::new(Barrier::new(2));
    let first_pool = pool.clone();
    let first_start = Arc::clone(&start);
    let first_producer = tokio::spawn(async move {
        first_start.wait().await;
        enqueue_due_certificate_renewal_tasks(
            &first_pool,
            as_of,
            renew_before,
            10,
            "renewal-concurrent-producer-a",
        )
        .await
    });
    let second_pool = pool.clone();
    let second_start = Arc::clone(&start);
    let second_producer = tokio::spawn(async move {
        second_start.wait().await;
        enqueue_due_certificate_renewal_tasks(
            &second_pool,
            as_of,
            renew_before,
            10,
            "renewal-concurrent-producer-b",
        )
        .await
    });
    Ok((first_producer.await??, second_producer.await??))
}

fn assert_concurrent_report_dispositions(
    first_report: &CertificateRenewalTaskEnqueueReport,
    second_report: &CertificateRenewalTaskEnqueueReport,
    expected_ids: &[String],
) {
    for report in [first_report, second_report] {
        assert_eq!(report.requested_limit, 10);
        assert_eq!(report.selected, expected_ids.len());
        assert_eq!(
            report
                .results
                .iter()
                .map(|result| result.candidate.id.clone())
                .collect::<Vec<_>>(),
            expected_ids
        );
    }
    let mut dispositions_by_certificate = BTreeMap::new();
    for report in [first_report, second_report] {
        for result in &report.results {
            dispositions_by_certificate
                .entry(result.candidate.id.clone())
                .or_insert_with(Vec::new)
                .push(result.disposition);
        }
    }
    assert_eq!(
        first_report.created + second_report.created,
        expected_ids.len()
    );
    assert_eq!(
        first_report.idempotent + second_report.idempotent,
        expected_ids.len()
    );
    for certificate_id in expected_ids {
        let dispositions = dispositions_by_certificate
            .get(certificate_id)
            .expect("each eligible certificate must be reported by both producers");
        assert_eq!(dispositions.len(), 2);
        assert_eq!(
            dispositions
                .iter()
                .filter(|disposition| {
                    matches!(
                        disposition,
                        CertificateRenewalTaskEnqueueDisposition::Created
                    )
                })
                .count(),
            1
        );
        assert_eq!(
            dispositions
                .iter()
                .filter(|disposition| {
                    matches!(
                        disposition,
                        CertificateRenewalTaskEnqueueDisposition::Idempotent
                    )
                })
                .count(),
            1
        );
    }
}

async fn assert_one_task_per_certificate(
    pool: &sqlx::PgPool,
    expected_ids: &[String],
) -> anyhow::Result<()> {
    let task_counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT input ->> 'certificate_id' AS certificate_id, count(*)::bigint
         FROM scheduler_tasks
         WHERE task_type = $1
         GROUP BY input ->> 'certificate_id'
         ORDER BY input ->> 'certificate_id'",
    )
    .bind(PRIVATE_CA_RENEWAL_TASK_TYPE)
    .fetch_all(pool)
    .await?;
    let mut expected_task_counts: Vec<(String, i64)> = expected_ids
        .iter()
        .map(|certificate_id| (certificate_id.clone(), 1))
        .collect();
    expected_task_counts.sort_unstable();
    assert_eq!(task_counts, expected_task_counts);
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal batch acceptance step"]
async fn due_renewal_batch_is_idempotent_under_two_concurrent_producers() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let renew_before = Duration::hours(1);
        let first = revalidation_context(
            &pool,
            &format!("concurrent-first-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:40:00"),
        )
        .await?;
        let second = revalidation_context(
            &pool,
            &format!("concurrent-second-{}", Uuid::new_v4().simple()),
            as_of,
            fixed_time("2026-12-25T17:50:00"),
        )
        .await?;
        assert_ne!(first.tenant_id, second.tenant_id);
        assert_ne!(first.organization_id, second.organization_id);

        let expected_candidates =
            db::list_certificates_due_for_renewal(&pool, as_of, renew_before, 10).await?;
        assert_eq!(expected_candidates.len(), 2);
        assert_eq!(
            expected_candidates
                .iter()
                .map(|candidate| candidate.id.as_str())
                .collect::<Vec<_>>(),
            vec![first.id.as_str(), second.id.as_str()]
        );
        let expected_ids: Vec<String> = expected_candidates
            .iter()
            .map(|candidate| candidate.id.clone())
            .collect();
        let (first_report, second_report) =
            run_concurrent_renewal_producers(&pool, as_of, renew_before).await?;
        assert_concurrent_report_dispositions(&first_report, &second_report, &expected_ids);
        assert_one_task_per_certificate(&pool, &expected_ids).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
