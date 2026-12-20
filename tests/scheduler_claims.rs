//! Scheduler claim/fencing acceptance against fresh PostgreSQL 17.
//!
//! The test uses two independent pools to prove that PostgreSQL, rather than
//! process-local memory, selects one claimant. It also verifies fencing on
//! renewal/completion, expiry replacement, terminal-state replacement, and
//! the explicit Global RLS scope used by scheduler maintenance code.

use anyhow::Context;
use keylo::db;
use keylo::models::{SchedulerClaimCompletion, SchedulerTaskCompletionInput};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_scheduler_claim_")
        .expect("only generated scheduler claim databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn assert_generated_role_name(name: &str) {
    let suffix = name
        .strip_prefix("scheduler_claim_runtime_")
        .expect("only generated scheduler claim roles may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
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

async fn drop_role(maintenance_url: &str, role_name: &str) -> anyhow::Result<()> {
    assert_generated_role_name(role_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS \"{role_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

async fn fresh_database() -> anyhow::Result<(String, String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_scheduler_claim_{}", Uuid::new_v4().simple());
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    assert_generated_database_name(&database_name);
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url).await?;
    Ok((maintenance_url, database_name, database_url, pool))
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Rust scheduler acceptance step"]
async fn scheduler_claims_select_one_owner_and_reject_stale_fencing_writes() -> anyhow::Result<()> {
    let (maintenance_url, database_name, database_url, pool) = fresh_database().await?;
    let role_name = format!("scheduler_claim_runtime_{}", Uuid::new_v4().simple());
    assert_generated_role_name(&role_name);
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("scheduler claim migration must be replayable")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261224090000_add_scheduler_claims.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("scheduler claim migration body must be safe to replay")?;

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{role_name}\" NOSUPERUSER NOBYPASSRLS NOLOGIN;
             GRANT USAGE ON SCHEMA public TO \"{role_name}\";
             GRANT SELECT, INSERT, UPDATE ON public.scheduler_claims TO \"{role_name}\";"
        )))
        .execute(&pool)
        .await?;

        let mut task_setup = pool.begin().await?;
        db::set_global_scope(&mut task_setup).await?;
        for task_id in ["scheduler-claim-task", "scheduler-claim-task-2"] {
            sqlx::query(
                "INSERT INTO scheduler_tasks
                    (id, task_type, task_version, input, status, created_by)
                 VALUES ($1, 'third-party-user-import', 1, '{}'::jsonb, 'queued', 'claim-test')",
            )
            .bind(task_id)
            .execute(&mut *task_setup)
            .await?;
        }
        task_setup.commit().await?;

        let first_pool = db::init_db_pool(&database_url).await?;
        let second_pool = db::init_db_pool(&database_url).await?;
        // Run two independent task races through two independent pools. This
        // checks that the durable rows, rather than an in-process map, select
        // one owner for each task when both workers start together.
        let (first_a, second_a, first_b, second_b) = tokio::join!(
            db::claim_scheduler_task(&first_pool, "scheduler-claim-task", "worker-a", 2),
            db::claim_scheduler_task(&second_pool, "scheduler-claim-task", "worker-b", 2),
            db::claim_scheduler_task(&first_pool, "scheduler-claim-task-2", "worker-a", 2),
            db::claim_scheduler_task(&second_pool, "scheduler-claim-task-2", "worker-b", 2),
        );
        let first_a = first_a?;
        let second_a = second_a?;
        let first_b = first_b?;
        let second_b = second_b?;
        assert_eq!(first_a.is_some() as u8 + second_a.is_some() as u8, 1);
        assert_eq!(first_b.is_some() as u8 + second_b.is_some() as u8, 1);
        let winner = first_a
            .or(second_a)
            .expect("one worker must claim the first task");
        let second_winner = first_b
            .or(second_b)
            .expect("one worker must claim the second task");
        assert_eq!(winner.fencing_token, 1);
        assert_eq!(winner.attempt, 1);
        assert_eq!(second_winner.fencing_token, 1);
        assert_eq!(second_winner.attempt, 1);
        assert!(
            db::start_scheduler_task(
                &pool,
                &second_winner.task_id,
                &second_winner.worker_id,
                second_winner.fencing_token,
            )
            .await?
        );
        let stale_result = SchedulerTaskCompletionInput {
            completion: SchedulerClaimCompletion::Succeeded,
            result: Some(json!({"stale": true})),
            error_code: None,
            error_message: None,
        };
        let second_result = SchedulerTaskCompletionInput {
            completion: SchedulerClaimCompletion::Succeeded,
            result: Some(json!({"task": "second"})),
            error_code: None,
            error_message: None,
        };
        assert!(
            db::complete_scheduler_task_with_result(
                &pool,
                &second_winner.task_id,
                &second_winner.worker_id,
                second_winner.fencing_token,
                &second_result,
            )
            .await?
        );
        let winning_worker = winner.worker_id.clone();
        let losing_worker = if winning_worker == "worker-a" {
            "worker-b"
        } else {
            "worker-a"
        };
        assert!(
            db::start_scheduler_task(
                &pool,
                &winner.task_id,
                &winning_worker,
                winner.fencing_token,
            )
            .await?
        );

        assert!(
            !db::renew_scheduler_task(
                &pool,
                &winner.task_id,
                losing_worker,
                winner.fencing_token,
                2,
            )
            .await?
        );
        assert!(
            db::renew_scheduler_task(
                &pool,
                &winner.task_id,
                &winning_worker,
                winner.fencing_token,
                2,
            )
            .await?
        );
        assert!(
            !db::complete_scheduler_task_with_result(
                &pool,
                &winner.task_id,
                losing_worker,
                winner.fencing_token,
                &stale_result,
            )
            .await?
        );

        tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
        assert!(
            !db::cancel_scheduler_task(
                &pool,
                &winner.task_id,
                &winning_worker,
                winner.fencing_token,
            )
            .await?
        );
        let replacement = db::claim_scheduler_task(&pool, &winner.task_id, losing_worker, 2)
            .await?
            .expect("expired lease must be replaceable");
        assert_eq!(replacement.fencing_token, 2);
        assert_eq!(replacement.attempt, 2);
        assert!(
            !db::complete_scheduler_task_with_result(
                &pool,
                &winner.task_id,
                &winning_worker,
                winner.fencing_token,
                &stale_result,
            )
            .await?
        );
        let replacement_result = SchedulerTaskCompletionInput {
            completion: SchedulerClaimCompletion::Succeeded,
            result: Some(json!({"task": "replacement"})),
            error_code: None,
            error_message: None,
        };
        assert!(
            db::complete_scheduler_task_with_result(
                &pool,
                &replacement.task_id,
                losing_worker,
                replacement.fencing_token,
                &replacement_result,
            )
            .await?
        );
        let terminal = db::get_scheduler_claim(&pool, &winner.task_id)
            .await?
            .expect("completed claim must remain durable");
        assert_eq!(terminal.state, "succeeded");
        assert!(terminal.completed_at.is_some());

        let persisted = db::get_scheduler_task(&pool, &winner.task_id)
            .await?
            .expect("completed task must remain durable");
        assert_eq!(persisted.status, "succeeded");
        assert_eq!(persisted.attempts, 2);
        let mut result_scope = pool.begin().await?;
        db::set_global_scope(&mut result_scope).await?;
        let stored_result: serde_json::Value =
            sqlx::query_scalar("SELECT result FROM scheduler_tasks WHERE id = $1")
                .bind(&winner.task_id)
                .fetch_one(&mut *result_scope)
                .await?;
        assert_eq!(stored_result, json!({"task": "replacement"}));
        result_scope.rollback().await?;

        // A retry coordinator may requeue a terminal task before issuing a
        // new claim. This setup write is outside the worker path under test.
        let mut retry_setup = pool.begin().await?;
        db::set_global_scope(&mut retry_setup).await?;
        sqlx::query(
            "UPDATE scheduler_tasks
             SET status = 'queued', result = NULL, error_code = NULL,
                 error_message = NULL, cancelled_at = NULL, updated_at = NOW()
             WHERE id = $1",
        )
        .bind(&winner.task_id)
        .execute(&mut *retry_setup)
        .await?;
        retry_setup.commit().await?;

        let next = db::claim_scheduler_task(&pool, &winner.task_id, "worker-c", 2)
            .await?
            .expect("terminal claim may be scheduled again");
        assert_eq!(next.fencing_token, 3);
        assert!(
            db::start_scheduler_task(&pool, &next.task_id, "worker-c", next.fencing_token).await?
        );
        let cancelled_result = SchedulerTaskCompletionInput {
            completion: SchedulerClaimCompletion::Cancelled,
            result: None,
            error_code: Some("cancelled_by_test".to_owned()),
            error_message: Some("test cancellation".to_owned()),
        };
        assert!(
            db::complete_scheduler_task_with_result(
                &pool,
                &next.task_id,
                "worker-c",
                next.fencing_token,
                &cancelled_result,
            )
            .await?
        );
        let cancelled = db::get_scheduler_task(&pool, &winner.task_id)
            .await?
            .expect("cancelled task must remain durable");
        assert_eq!(cancelled.status, "cancelled");

        let mut no_scope = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{role_name}\""
        )))
        .execute(&mut *no_scope)
        .await?;
        let hidden: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_claims")
            .fetch_one(&mut *no_scope)
            .await?;
        assert_eq!(hidden, 0, "scheduler rows require explicit Global scope");
        db::set_global_scope(&mut no_scope).await?;
        let visible: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduler_claims")
            .fetch_one(&mut *no_scope)
            .await?;
        assert_eq!(visible, 2);
        no_scope.rollback().await?;
        first_pool.close().await;
        second_pool.close().await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    drop_role(&maintenance_url, &role_name).await?;
    result
}
