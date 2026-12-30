use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    EnqueueSchedulerTaskRequest, EnqueueSchedulerTaskResult, SchedulerTaskCatalogEntry,
    SchedulerTaskSummary, MAX_SCHEDULER_INPUT_BYTES, SCHEDULER_STATUS_CANCELLED,
    SCHEDULER_STATUS_QUEUED,
};

const SELECT_TASK_SUMMARY: &str = "SELECT id, task_type, task_version, status, attempts,
    error_code, error_message, created_by, created_at, updated_at, cancelled_at
    FROM scheduler_tasks";

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn normalize_task_type(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 120
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        bail!("scheduler_task_type_invalid");
    }
    Ok(value.to_owned())
}

fn normalize_idempotency_key(value: Option<&str>) -> Result<Option<String>> {
    let Some(value) = value else { return Ok(None) };
    let value = value.trim();
    if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        bail!("scheduler_idempotency_key_invalid");
    }
    Ok(Some(value.to_owned()))
}

fn validate_input(input: &serde_json::Value) -> Result<()> {
    if !input.is_object() {
        bail!("scheduler_input_object_required");
    }
    let size = serde_json::to_vec(input)?.len();
    if size > MAX_SCHEDULER_INPUT_BYTES {
        bail!("scheduler_input_too_large");
    }
    Ok(())
}

async fn insert_scheduler_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: Option<&str>,
    task_id: &str,
    task_type: &str,
    status: &str,
) -> Result<()> {
    let detail = format!("task_id={task_id};task_type={task_type};status={status}");
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(detail)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn find_idempotent_task(
    transaction: &mut Transaction<'_, Postgres>,
    task_type: &str,
    idempotency_key: &str,
    input: &serde_json::Value,
) -> Result<Option<SchedulerTaskSummary>> {
    let Some(existing) = sqlx::query_as::<_, SchedulerTaskSummary>(sqlx::AssertSqlSafe(format!(
        "{SELECT_TASK_SUMMARY} WHERE task_type = $1 AND idempotency_key = $2"
    )))
    .bind(task_type)
    .bind(idempotency_key)
    .fetch_optional(&mut **transaction)
    .await?
    else {
        return Ok(None);
    };
    let same_input: bool = sqlx::query_scalar(
        "SELECT input = $3::jsonb FROM scheduler_tasks
         WHERE id = $1 AND task_type = $2",
    )
    .bind(&existing.id)
    .bind(task_type)
    .bind(input)
    .fetch_one(&mut **transaction)
    .await?;
    if !same_input {
        bail!("scheduler_idempotency_conflict");
    }
    Ok(Some(existing))
}

pub async fn list_scheduler_task_catalog(pool: &PgPool) -> Result<Vec<SchedulerTaskCatalogEntry>> {
    let mut transaction = global_transaction(pool).await?;
    let entries = sqlx::query_as::<_, SchedulerTaskCatalogEntry>(
        "SELECT task_type, version, enabled, input_schema, retry_limit, timeout_seconds,
                cancellation_policy, idempotency_policy, description, created_at, updated_at
         FROM scheduler_task_catalog
         ORDER BY task_type",
    )
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(entries)
}

pub async fn enqueue_scheduler_task(
    pool: &PgPool,
    request: &EnqueueSchedulerTaskRequest,
    actor: &str,
) -> Result<EnqueueSchedulerTaskResult> {
    let mut transaction = global_transaction(pool).await?;
    let result =
        enqueue_scheduler_task_in_transaction(&mut transaction, request, actor, Some(actor))
            .await?;
    transaction.commit().await?;
    Ok(result)
}

/// Enqueue and audit in the caller's transaction without committing it.
/// The audit actor may be absent for a system event when the caller records
/// the human actor in its own scoped audit in the same transaction.
pub(crate) async fn enqueue_scheduler_task_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    request: &EnqueueSchedulerTaskRequest,
    created_by: &str,
    audit_actor: Option<&str>,
) -> Result<EnqueueSchedulerTaskResult> {
    let task_type = normalize_task_type(&request.task_type)?;
    let idempotency_key = normalize_idempotency_key(request.idempotency_key.as_deref())?;
    validate_input(&request.input)?;
    let catalog = sqlx::query_as::<_, SchedulerTaskCatalogEntry>(
        "SELECT task_type, version, enabled, input_schema, retry_limit, timeout_seconds,
                cancellation_policy, idempotency_policy, description, created_at, updated_at
         FROM scheduler_task_catalog
         WHERE task_type = $1
         FOR SHARE",
    )
    .bind(&task_type)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("scheduler_task_unknown"))?;
    if !catalog.enabled {
        bail!("scheduler_task_disabled");
    }
    if catalog.idempotency_policy == "required" && idempotency_key.is_none() {
        bail!("scheduler_idempotency_key_required");
    }

    if let Some(key) = &idempotency_key {
        if let Some(existing) =
            find_idempotent_task(transaction, &task_type, key, &request.input).await?
        {
            return Ok(EnqueueSchedulerTaskResult {
                task: existing,
                idempotent: true,
            });
        }
    }

    let id = Uuid::new_v4().to_string();
    let task = sqlx::query_as::<_, SchedulerTaskSummary>(sqlx::AssertSqlSafe(
        "INSERT INTO scheduler_tasks
            (id, task_type, task_version, idempotency_key, input, status, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT DO NOTHING
         RETURNING id, task_type, task_version, status, attempts, error_code, error_message,
                   created_by, created_at, updated_at, cancelled_at"
            .to_owned(),
    ))
    .bind(&id)
    .bind(&task_type)
    .bind(catalog.version)
    .bind(&idempotency_key)
    .bind(&request.input)
    .bind(SCHEDULER_STATUS_QUEUED)
    .bind(created_by)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(task) = task else {
        let key = idempotency_key
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("scheduler_task_insert_conflict"))?;
        let task = find_idempotent_task(transaction, &task_type, key, &request.input)
            .await?
            .ok_or_else(|| anyhow::anyhow!("scheduler_task_insert_conflict"))?;
        return Ok(EnqueueSchedulerTaskResult {
            task,
            idempotent: true,
        });
    };
    insert_scheduler_audit(
        transaction,
        "scheduler.task.enqueued",
        audit_actor,
        &task.id,
        &task.task_type,
        &task.status,
    )
    .await?;
    Ok(EnqueueSchedulerTaskResult {
        task,
        idempotent: false,
    })
}

pub async fn get_scheduler_task(
    pool: &PgPool,
    task_id: &str,
) -> Result<Option<SchedulerTaskSummary>> {
    let mut transaction = global_transaction(pool).await?;
    let task = sqlx::query_as::<_, SchedulerTaskSummary>(sqlx::AssertSqlSafe(format!(
        "{SELECT_TASK_SUMMARY} WHERE id = $1"
    )))
    .bind(task_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(task)
}

pub async fn cancel_persisted_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    actor: &str,
) -> Result<Option<SchedulerTaskSummary>> {
    let mut transaction = global_transaction(pool).await?;
    let current = sqlx::query_as::<_, SchedulerTaskSummary>(sqlx::AssertSqlSafe(format!(
        "{SELECT_TASK_SUMMARY} WHERE id = $1 FOR UPDATE"
    )))
    .bind(task_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if current.status != SCHEDULER_STATUS_QUEUED {
        bail!("scheduler_task_not_cancellable");
    }
    let task = sqlx::query_as::<_, SchedulerTaskSummary>(sqlx::AssertSqlSafe(
        "UPDATE scheduler_tasks
         SET status = $2, cancelled_at = NOW(), updated_at = NOW()
         WHERE id = $1
         RETURNING id, task_type, task_version, status, attempts, error_code, error_message,
                   created_by, created_at, updated_at, cancelled_at"
            .to_owned(),
    ))
    .bind(task_id)
    .bind(SCHEDULER_STATUS_CANCELLED)
    .fetch_one(&mut *transaction)
    .await?;
    insert_scheduler_audit(
        &mut transaction,
        "scheduler.task.cancelled",
        Some(actor),
        &task.id,
        &task.task_type,
        &task.status,
    )
    .await?;
    transaction.commit().await?;
    Ok(Some(task))
}
