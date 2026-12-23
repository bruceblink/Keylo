use anyhow::Result;
use chrono::{Duration, NaiveDateTime};
use sqlx::{Postgres, Transaction};

use crate::scheduler_backoff::calculate_scheduler_backoff;

pub(crate) const SCHEDULER_BACKOFF_BASE_SECONDS: u64 = 1;
pub(crate) const SCHEDULER_BACKOFF_MAX_SECONDS: u64 = 300;

pub(crate) fn next_scheduler_available_at(
    task_id: &str,
    attempt: i32,
    now: NaiveDateTime,
) -> Result<NaiveDateTime> {
    let attempt =
        u32::try_from(attempt).map_err(|_| anyhow::anyhow!("scheduler_attempt_invalid"))?;
    let delay = calculate_scheduler_backoff(
        task_id,
        attempt,
        std::time::Duration::from_secs(SCHEDULER_BACKOFF_BASE_SECONDS),
        std::time::Duration::from_secs(SCHEDULER_BACKOFF_MAX_SECONDS),
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let delay = Duration::from_std(delay)
        .map_err(|_| anyhow::anyhow!("scheduler_backoff_duration_invalid"))?;
    Ok(now + delay)
}

pub(crate) async fn set_scheduler_retry_available_at(
    transaction: &mut Transaction<'_, Postgres>,
    task_id: &str,
    attempt: i32,
) -> Result<NaiveDateTime> {
    let now: NaiveDateTime = sqlx::query_scalar("SELECT clock_timestamp()::timestamp")
        .fetch_one(&mut **transaction)
        .await?;
    let available_at = next_scheduler_available_at(task_id, attempt, now)?;
    sqlx::query(
        "UPDATE scheduler_tasks
         SET available_at = $2
         WHERE id = $1",
    )
    .bind(task_id)
    .bind(available_at)
    .execute(&mut **transaction)
    .await?;
    Ok(available_at)
}
