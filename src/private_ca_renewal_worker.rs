//! Run one certificate renewal task through the persistent Tokio scheduler.
//!
//! The generic scheduler owns claiming, lease renewal, fencing, completion and
//! retry persistence. This adapter only maps the metadata-only renewal executor
//! into that callback shape and never calls scheduler state functions directly.

use chrono::NaiveDateTime;
use sqlx::PgPool;

use crate::private_ca_renewal_executor::execute_private_ca_renewal_task;
use crate::private_ca_renewal_scheduler::PRIVATE_CA_RENEWAL_TASK_TYPE;
use crate::scheduler_worker::{ExecutionFailure, SchedulerWorker, SchedulerWorkerReport};

/// Claim and execute one renewal task through the generic scheduler worker.
///
/// The callback accepts only the task metadata and returns the public result
/// produced by `execute_private_ca_renewal_task`. The worker performs all
/// claim, lease, fencing and completion/requeue writes.
pub async fn run_private_ca_renewal_once(
    worker: &SchedulerWorker,
    pool: &PgPool,
    as_of: NaiveDateTime,
) -> anyhow::Result<Option<SchedulerWorkerReport>> {
    let pool = pool.clone();
    worker
        .run_once_for_task_type(
            PRIVATE_CA_RENEWAL_TASK_TYPE,
            move |task, _claim, _cancellation| {
                let pool = pool.clone();
                async move {
                    execute_private_ca_renewal_task(&pool, &task, as_of)
                        .await
                        .map_err(|error| {
                            if error.is_retryable() {
                                ExecutionFailure::retryable(error.code(), error.to_string())
                            } else {
                                ExecutionFailure::permanent(error.code(), error.to_string())
                            }
                        })
                }
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_ca_renewal_executor::PrivateCaRenewalExecutorError;

    #[test]
    fn executor_failure_mapping_preserves_retry_classification() {
        let permanent = PrivateCaRenewalExecutorError::Stale;
        let permanent_failure = map_failure(permanent);
        assert!(!permanent_failure.retryable);
        assert_eq!(permanent_failure.code, "private_ca_renewal_task_stale");

        let retryable = PrivateCaRenewalExecutorError::RevalidationFailed(anyhow::anyhow!(
            "database unavailable"
        ));
        let retryable_failure = map_failure(retryable);
        assert!(retryable_failure.retryable);
        assert_eq!(
            retryable_failure.code,
            "private_ca_renewal_revalidation_failed"
        );
    }

    fn map_failure(error: PrivateCaRenewalExecutorError) -> ExecutionFailure {
        if error.is_retryable() {
            ExecutionFailure::retryable(error.code(), error.to_string())
        } else {
            ExecutionFailure::permanent(error.code(), error.to_string())
        }
    }
}
