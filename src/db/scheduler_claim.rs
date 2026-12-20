use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};

use crate::models::{SchedulerClaim, SchedulerClaimCompletion, SchedulerTaskCompletionInput};

pub(crate) const MAX_LEASE_SECONDS: i64 = 86_400;

pub(crate) async fn insert_worker_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    worker_id: &str,
    task_id: &str,
    task_type: &str,
    status: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(worker_id)
    .bind(format!(
        "task_id={task_id};task_type={task_type};status={status}"
    ))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(crate) async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn validate_claim_input(task_id: &str, worker_id: &str, lease_seconds: i64) -> Result<()> {
    validate_claim_identity(task_id, worker_id)?;
    if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
        bail!("scheduler_lease_seconds_invalid");
    }
    Ok(())
}

pub(crate) fn validate_claim_identity(task_id: &str, worker_id: &str) -> Result<()> {
    if task_id.trim().is_empty() || task_id.len() > 255 || task_id.chars().any(char::is_control) {
        bail!("scheduler_task_id_invalid");
    }
    if worker_id.trim().is_empty()
        || worker_id.len() > 255
        || worker_id.chars().any(char::is_control)
    {
        bail!("scheduler_worker_id_invalid");
    }
    Ok(())
}

pub(crate) async fn lock_active_claim(
    transaction: &mut Transaction<'_, Postgres>,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
) -> Result<Option<SchedulerClaim>> {
    Ok(sqlx::query_as::<_, SchedulerClaim>(
        "SELECT task_id, worker_id, fencing_token, lease_expires_at, state,
                attempt, last_error, created_at, updated_at, completed_at
         FROM scheduler_claims
         WHERE task_id = $1 AND worker_id = $2 AND fencing_token = $3
           AND state = 'claimed' AND lease_expires_at > clock_timestamp()
         FOR UPDATE",
    )
    .bind(task_id)
    .bind(worker_id)
    .bind(fencing_token)
    .fetch_optional(&mut **transaction)
    .await?)
}

/// Atomically claim a task when it has no active owner or its previous lease
/// has expired. PostgreSQL row locking makes concurrent callers single-winner.
pub async fn claim_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    lease_seconds: i64,
) -> Result<Option<SchedulerClaim>> {
    validate_claim_input(task_id, worker_id, lease_seconds)?;
    let mut transaction = global_transaction(pool).await?;
    let claim = sqlx::query_as::<_, SchedulerClaim>(
        "INSERT INTO scheduler_claims (
             task_id, worker_id, fencing_token, lease_expires_at, state, attempt
         ) VALUES ($1, $2, 1,
                   clock_timestamp() + ($3::double precision * INTERVAL '1 second'),
                   'claimed', 1)
         ON CONFLICT (task_id) DO UPDATE
         SET worker_id = EXCLUDED.worker_id,
             fencing_token = scheduler_claims.fencing_token + 1,
             lease_expires_at = EXCLUDED.lease_expires_at,
             state = 'claimed',
             attempt = scheduler_claims.attempt + 1,
             last_error = NULL,
             updated_at = NOW(),
             completed_at = NULL
         WHERE scheduler_claims.lease_expires_at <= clock_timestamp()
            OR scheduler_claims.state IN ('succeeded', 'failed', 'cancelled')
         RETURNING task_id, worker_id, fencing_token, lease_expires_at, state,
                   attempt, last_error, created_at, updated_at, completed_at",
    )
    .bind(task_id)
    .bind(worker_id)
    .bind(lease_seconds)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(claim)
}

/// Renew only while the caller still owns the current fencing token and lease.
pub async fn renew_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
    lease_seconds: i64,
) -> Result<bool> {
    validate_claim_input(task_id, worker_id, lease_seconds)?;
    if fencing_token < 1 {
        bail!("scheduler_fencing_token_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let updated = sqlx::query(
        "UPDATE scheduler_claims
         SET lease_expires_at = clock_timestamp() + ($4::double precision * INTERVAL '1 second'),
             updated_at = NOW()
         WHERE task_id = $1 AND worker_id = $2 AND fencing_token = $3
           AND state = 'claimed' AND lease_expires_at > clock_timestamp()",
    )
    .bind(task_id)
    .bind(worker_id)
    .bind(fencing_token)
    .bind(lease_seconds)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    transaction.commit().await?;
    Ok(updated)
}

/// Complete a task only with the current worker and unexpired fencing token.
pub async fn complete_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
    completion: SchedulerClaimCompletion,
    last_error: Option<&str>,
) -> Result<bool> {
    validate_claim_identity(task_id, worker_id)?;
    if fencing_token < 1 {
        bail!("scheduler_completion_input_invalid");
    }
    if last_error.is_some_and(|value| value.len() > 4_096) {
        bail!("scheduler_error_too_long");
    }
    let mut transaction = global_transaction(pool).await?;
    let updated = sqlx::query(
        "UPDATE scheduler_claims
         SET state = $4, last_error = $5, completed_at = NOW(),
             lease_expires_at = clock_timestamp(), updated_at = NOW()
         WHERE task_id = $1 AND worker_id = $2 AND fencing_token = $3
           AND state = 'claimed' AND lease_expires_at > clock_timestamp()",
    )
    .bind(task_id)
    .bind(worker_id)
    .bind(fencing_token)
    .bind(completion.as_str())
    .bind(last_error)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    transaction.commit().await?;
    Ok(updated)
}

/// Move a claimed task into `running` while holding the current claim row.
/// A replacement worker can call this for an already-running task after the
/// previous worker's lease expires; terminal task states remain immutable.
pub async fn start_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
) -> Result<bool> {
    validate_claim_identity(task_id, worker_id)?;
    if fencing_token < 1 {
        bail!("scheduler_fencing_token_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let Some(claim) =
        lock_active_claim(&mut transaction, task_id, worker_id, fencing_token).await?
    else {
        transaction.commit().await?;
        return Ok(false);
    };
    let updated = sqlx::query(
        "UPDATE scheduler_tasks
         SET status = 'running', attempts = GREATEST(attempts, $2), updated_at = NOW()
         WHERE id = $1 AND status IN ('queued', 'running')",
    )
    .bind(task_id)
    .bind(claim.attempt)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    transaction.commit().await?;
    Ok(updated)
}

/// Atomically write a task result and complete the current claim.
///
/// The task row and claim row are updated in one transaction. This is the
/// required worker write path: a stale worker cannot persist a result merely
/// by knowing the task ID because the claim lock and fencing conditions are
/// checked before either row is committed.
pub async fn complete_scheduler_task_with_result(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
    input: &SchedulerTaskCompletionInput,
) -> Result<bool> {
    validate_claim_identity(task_id, worker_id)?;
    if fencing_token < 1 {
        bail!("scheduler_fencing_token_invalid");
    }
    if input.result.as_ref().is_some_and(|value| {
        serde_json::to_vec(value)
            .map(|bytes| bytes.len() > 1_048_576)
            .unwrap_or(true)
    }) {
        bail!("scheduler_result_too_large");
    }
    if input
        .error_code
        .as_deref()
        .is_some_and(|value| value.len() > 255 || value.chars().any(char::is_control))
    {
        bail!("scheduler_error_code_invalid");
    }
    if input
        .error_message
        .as_deref()
        .is_some_and(|value| value.len() > 2_000 || value.chars().any(char::is_control))
    {
        bail!("scheduler_error_message_invalid");
    }

    let mut transaction = global_transaction(pool).await?;
    let Some(claim) =
        lock_active_claim(&mut transaction, task_id, worker_id, fencing_token).await?
    else {
        transaction.commit().await?;
        return Ok(false);
    };

    let task_updated = sqlx::query(
        "UPDATE scheduler_tasks
         SET status = $2,
             attempts = GREATEST(attempts, $3),
             result = $4,
             error_code = $5,
             error_message = $6,
             cancelled_at = CASE WHEN $2 = 'cancelled' THEN clock_timestamp() ELSE NULL END,
             updated_at = NOW()
         WHERE id = $1 AND status = 'running'",
    )
    .bind(task_id)
    .bind(input.completion.as_str())
    .bind(claim.attempt)
    .bind(input.result.as_ref())
    .bind(input.error_code.as_deref())
    .bind(input.error_message.as_deref())
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if !task_updated {
        transaction.rollback().await?;
        return Ok(false);
    }

    let claim_updated = sqlx::query(
        "UPDATE scheduler_claims
         SET state = $4,
             last_error = $5,
             completed_at = clock_timestamp(),
             lease_expires_at = clock_timestamp(),
             updated_at = NOW()
         WHERE task_id = $1 AND worker_id = $2 AND fencing_token = $3
           AND state = 'claimed' AND lease_expires_at > clock_timestamp()",
    )
    .bind(task_id)
    .bind(worker_id)
    .bind(fencing_token)
    .bind(input.completion.as_str())
    .bind(input.error_message.as_deref())
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if !claim_updated {
        transaction.rollback().await?;
        return Ok(false);
    }
    let task_type: String =
        sqlx::query_scalar("SELECT task_type FROM scheduler_tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&mut *transaction)
            .await?;
    insert_worker_audit(
        &mut transaction,
        "scheduler.task.completed",
        worker_id,
        task_id,
        &task_type,
        input.completion.as_str(),
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Cancel is a fenced terminal completion, kept as a named operation for the
/// scheduler API and audit layer.
pub async fn cancel_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
) -> Result<bool> {
    complete_scheduler_task(
        pool,
        task_id,
        worker_id,
        fencing_token,
        SchedulerClaimCompletion::Cancelled,
        None,
    )
    .await
}

pub async fn get_scheduler_claim(pool: &PgPool, task_id: &str) -> Result<Option<SchedulerClaim>> {
    if task_id.trim().is_empty() || task_id.len() > 255 {
        bail!("scheduler_task_id_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let claim = sqlx::query_as::<_, SchedulerClaim>(
        "SELECT task_id, worker_id, fencing_token, lease_expires_at, state,
                attempt, last_error, created_at, updated_at, completed_at
         FROM scheduler_claims WHERE task_id = $1",
    )
    .bind(task_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(claim)
}
