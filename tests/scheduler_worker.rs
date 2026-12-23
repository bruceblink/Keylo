//! Persistent worker orchestration acceptance against PostgreSQL 17.
//!
//! The test uses independent pools to verify claim fencing, lease recovery,
//! lease renewal, retry requeue, and persistent effect deduplication.

use anyhow::Context;
use keylo::{
    db,
    models::EnqueueSchedulerTaskRequest,
    scheduler_worker::{ExecutionFailure, SchedulerWorker},
};
use serde_json::json;
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_scheduler_worker_")
        .expect("only generated scheduler worker databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn fresh_database() -> anyhow::Result<(String, String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_scheduler_worker_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url).await?;
    Ok((maintenance_url, database_url, database_name, pool))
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

async fn enqueue(pool: &PgPool, suffix: &str) -> anyhow::Result<String> {
    let task = db::enqueue_scheduler_task(
        pool,
        &EnqueueSchedulerTaskRequest {
            task_type: "third-party-user-import".to_owned(),
            input: json!({"provider":"test","users":[],"credential":"redacted"}),
            idempotency_key: Some(format!("worker-{suffix}-{}", Uuid::new_v4().simple())),
        },
        "scheduler-worker-test",
    )
    .await?;
    Ok(task.task.id)
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the scheduler Rust acceptance step"]
async fn scheduler_workers_coordinate_recovery_retry_renewal_and_effects() -> anyhow::Result<()> {
    let (maintenance_url, database_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("all scheduler migrations must be replayable")?;
        let pool_a = db::init_db_pool(&database_url).await?;
        let pool_b = db::init_db_pool(&database_url).await?;
        let worker_a = SchedulerWorker::new(pool_a.clone(), "worker-a", 1, 1)?;
        let worker_b = SchedulerWorker::new(pool_b.clone(), "worker-b", 1, 1)?;

        let dual_task = enqueue(&pool, "dual").await?;
        let first_effect = pool_a.clone();
        let second_effect = pool_b.clone();
        let (first, second) = tokio::join!(
            worker_a.run_once(move |_, claim, _| {
                let pool = first_effect.clone();
                async move {
                    let _ = db::record_scheduler_effect_once(
                        &pool,
                        &claim.task_id,
                        &claim.worker_id,
                        claim.fencing_token,
                        "external-import",
                    )
                    .await
                    .map_err(|error| worker_failure(error.to_string()))?;
                    Ok(json!({"owner":"a"}))
                }
            }),
            worker_b.run_once(move |_, claim, _| {
                let pool = second_effect.clone();
                async move {
                    let _ = db::record_scheduler_effect_once(
                        &pool,
                        &claim.task_id,
                        &claim.worker_id,
                        claim.fencing_token,
                        "external-import",
                    )
                    .await
                    .map_err(|error| worker_failure(error.to_string()))?;
                    Ok(json!({"owner":"b"}))
                }
            })
        );
        let first = first?;
        let second = second?;
        assert_eq!(first.is_some() as u8 + second.is_some() as u8, 1);
        let winner = first
            .or(second)
            .expect("one worker must claim the dual task");
        assert_eq!(winner.task_id, dual_task);
        assert!(winner.persisted);
        let effect_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_task_effects WHERE task_id = $1")
                .bind(&dual_task)
                .fetch_one(&pool)
                .await?;
        assert_eq!(effect_count, 1);

        let recovery_task = enqueue(&pool, "recovery").await?;
        let crash_pool = pool_a.clone();
        let crashed = worker_a
            .run_once(move |_, claim, _| {
                let pool = crash_pool.clone();
                async move {
                    db::record_scheduler_effect_once(
                        &pool,
                        &claim.task_id,
                        &claim.worker_id,
                        claim.fencing_token,
                        "crash-safe-effect",
                    )
                    .await
                    .map_err(|error| worker_failure(error.to_string()))?;
                    panic!("synthetic worker crash");
                }
            })
            .await?
            .expect("crash must have claimed a task");
        assert!(matches!(
            crashed.outcome,
            keylo::scheduler_runtime::WorkerOutcome::Panicked
        ));
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let recovery_pool = pool_b.clone();
        let recovered = worker_b
            .run_once(move |_, claim, _| {
                let pool = recovery_pool.clone();
                async move {
                    let inserted = db::record_scheduler_effect_once(
                        &pool,
                        &claim.task_id,
                        &claim.worker_id,
                        claim.fencing_token,
                        "crash-safe-effect",
                    )
                    .await
                    .map_err(|error| worker_failure(error.to_string()))?;
                    assert!(!inserted, "recovery must not repeat a recorded effect");
                    Ok(json!({"recovered":true}))
                }
            })
            .await?
            .expect("expired lease must be recovered");
        assert_eq!(recovered.task_id, recovery_task);
        assert_eq!(recovered.attempt, 2);
        assert!(recovered.persisted);
        assert!(
            !db::record_scheduler_effect_once(
                &pool_a,
                &recovery_task,
                "worker-a",
                1,
                "stale-worker-effect",
            )
            .await?
        );

        let renew_task = enqueue(&pool, "renew").await?;
        let renew_report = worker_a
            .run_once(|_, _, _| async {
                tokio::time::sleep(Duration::from_millis(1_600)).await;
                Ok(json!({"renewed":true}))
            })
            .await?
            .expect("renew task must be claimed");
        assert_eq!(renew_report.task_id, renew_task);
        assert!(renew_report.persisted);

        let retry_task = enqueue(&pool, "retry").await?;
        let retry_report = worker_a
            .run_once(|_, _, _| async { Err(worker_failure("temporary failure")) })
            .await?
            .expect("retry task must be claimed");
        assert_eq!(retry_report.task_id, retry_task);
        assert!(retry_report.requeued);
        assert!(
            db::claim_next_scheduler_task(&pool_a, "backoff-probe", 1)
                .await?
                .is_none(),
            "retry must not be claimable before its available_at time"
        );
        sqlx::query(
            "UPDATE scheduler_tasks
             SET available_at = clock_timestamp() - INTERVAL '1 second'
             WHERE id = $1",
        )
        .bind(&retry_task)
        .execute(&pool)
        .await?;
        let success = worker_a
            .run_once(|_, _, _| async { Ok(json!({"retried":true})) })
            .await?
            .expect("requeued task must be claimed again");
        assert_eq!(success.attempt, 2);
        assert!(success.persisted);

        let terminal_task = enqueue(&pool, "terminal").await?;
        for attempt in 1..=3 {
            let report = worker_a
                .run_once(|_, _, _| async { Err(worker_failure("terminal failure")) })
                .await?
                .expect("terminal task must be claimed");
            assert_eq!(report.task_id, terminal_task);
            if attempt < 3 {
                assert!(report.requeued);
                sqlx::query(
                    "UPDATE scheduler_tasks
                     SET available_at = clock_timestamp() - INTERVAL '1 second'
                     WHERE id = $1",
                )
                .bind(&terminal_task)
                .execute(&pool)
                .await?;
            } else {
                assert!(!report.requeued);
                assert!(report.persisted);
            }
        }
        assert!(worker_a
            .run_once(|_, _, _| async { Ok(json!({"unexpected":true})) })
            .await?
            .is_none());

        let cancel_task = enqueue(&pool, "cancel").await?;
        let cancel_worker = SchedulerWorker::new(pool_a.clone(), "worker-cancel", 1, 1)?;
        let cancel_signal = cancel_worker.clone();
        let cancelled = tokio::spawn(async move {
            cancel_worker
                .run_once(|_, _, cancellation| async move {
                    cancellation.cancelled().await;
                    Err(worker_failure("cooperative cancellation"))
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        cancel_signal.cancellation().cancel();
        let cancelled = cancelled.await??.expect("cancel task must be claimed");
        assert_eq!(cancelled.task_id, cancel_task);
        assert!(matches!(
            cancelled.outcome,
            keylo::scheduler_runtime::WorkerOutcome::Cancelled
        ));
        assert!(cancelled.persisted);

        let audit_details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE actor IN ('worker-a', 'worker-b')
               AND event_type LIKE 'scheduler.%'
             ORDER BY created_at",
        )
        .fetch_all(&pool)
        .await?;
        assert!(!audit_details.is_empty());
        assert!(audit_details
            .iter()
            .all(|detail| !detail.contains("redacted")));
        pool_a.close().await;
        pool_b.close().await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

fn worker_failure(message: impl Into<String>) -> ExecutionFailure {
    ExecutionFailure::retryable("scheduler_test_failure", message)
}
