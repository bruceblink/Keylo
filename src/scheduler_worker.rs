//! Persistent scheduler worker orchestration.
//!
//! PostgreSQL selects the task and owns fencing. Tokio owns the process-local
//! task handle, cancellation and bounded shutdown. This module connects the
//! two boundaries and never keeps idempotency state in process memory.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::db;
use crate::models::{
    SchedulerClaimCompletion, SchedulerTaskCompletionInput, SchedulerTaskExecution,
};
use crate::scheduler_runtime::{
    ClaimedTask, SchedulerRuntime, WorkerFailure, WorkerOutcome, WorkerReport,
};

/// An executor failure that can be persisted without exposing task input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionFailure {
    pub retryable: bool,
    pub code: String,
    pub message: String,
}

impl ExecutionFailure {
    pub fn retryable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            retryable: true,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn permanent(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            retryable: false,
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerWorkerReport {
    pub task_id: String,
    pub attempt: u32,
    pub outcome: WorkerOutcome,
    pub persisted: bool,
    pub requeued: bool,
}

type ExecutionSlot = Arc<Mutex<Option<Result<Value, ExecutionFailure>>>>;

#[derive(Clone)]
pub struct SchedulerWorker {
    pool: PgPool,
    worker_id: Arc<str>,
    lease_seconds: i64,
    runtime: SchedulerRuntime,
}

impl SchedulerWorker {
    pub fn new(
        pool: PgPool,
        worker_id: impl Into<String>,
        max_workers: usize,
        lease_seconds: i64,
    ) -> Result<Self> {
        let worker_id = worker_id.into();
        if worker_id.trim().is_empty() || worker_id.len() > 255 {
            return Err(anyhow!("scheduler_worker_id_invalid"));
        }
        if !(1..=86_400).contains(&lease_seconds) {
            return Err(anyhow!("scheduler_lease_seconds_invalid"));
        }
        Ok(Self {
            pool,
            worker_id: Arc::from(worker_id),
            lease_seconds,
            runtime: SchedulerRuntime::new(max_workers)
                .map_err(|error| anyhow!(error.to_string()))?,
        })
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.runtime.cancellation()
    }

    /// Claim and execute one task. A retryable failure is requeued when the
    /// catalog still allows another attempt. Panics and aborts leave the claim
    /// active until its lease expires, so another worker can recover it.
    pub async fn run_once<F, Fut>(&self, executor: F) -> Result<Option<SchedulerWorkerReport>>
    where
        F: FnOnce(SchedulerTaskExecution, ClaimedTask, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Value, ExecutionFailure>> + Send + 'static,
    {
        self.run_once_filtered(None, None, executor).await
    }

    /// Claim and execute one task of an exact catalog type.
    ///
    /// The database filter runs before a claim is created. This prevents a
    /// dedicated worker from permanently failing an enabled task owned by a
    /// different subsystem.
    pub async fn run_once_for_task_type<F, Fut>(
        &self,
        task_type: &str,
        executor: F,
    ) -> Result<Option<SchedulerWorkerReport>>
    where
        F: FnOnce(SchedulerTaskExecution, ClaimedTask, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Value, ExecutionFailure>> + Send + 'static,
    {
        self.run_once_filtered(Some(task_type), None, executor)
            .await
    }

    /// Claim only renewals for configured issuer, profile and subject bindings.
    pub async fn run_once_for_renewal_scopes<F, Fut>(
        &self,
        issuers: &[String],
        profiles: &[String],
        subjects: &[String],
        executor: F,
    ) -> Result<Option<SchedulerWorkerReport>>
    where
        F: FnOnce(SchedulerTaskExecution, ClaimedTask, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Value, ExecutionFailure>> + Send + 'static,
    {
        self.run_once_filtered(None, Some((issuers, profiles, subjects)), executor)
            .await
    }

    async fn run_once_filtered<F, Fut>(
        &self,
        task_type: Option<&str>,
        renewal_scopes: Option<(&[String], &[String], &[String])>,
        executor: F,
    ) -> Result<Option<SchedulerWorkerReport>>
    where
        F: FnOnce(SchedulerTaskExecution, ClaimedTask, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Value, ExecutionFailure>> + Send + 'static,
    {
        let claimed = match (task_type, renewal_scopes) {
            (_, Some((issuers, profiles, subjects))) => {
                db::claim_next_scheduler_renewal_task(
                    &self.pool,
                    &self.worker_id,
                    self.lease_seconds,
                    issuers,
                    profiles,
                    subjects,
                )
                .await?
            }
            (Some(task_type), None) => {
                db::claim_next_scheduler_task_of_type(
                    &self.pool,
                    &self.worker_id,
                    self.lease_seconds,
                    task_type,
                )
                .await?
            }
            (None, None) => {
                db::claim_next_scheduler_task(&self.pool, &self.worker_id, self.lease_seconds)
                    .await?
            }
        };
        let Some((task, claim_row)) = claimed else {
            return Ok(None);
        };
        let claim =
            ClaimedTask::try_from(&claim_row).map_err(|error| anyhow!(error.to_string()))?;
        let task_id = task.id.clone();
        let timeout_seconds = task.timeout_seconds.max(1) as u64;
        let slot: ExecutionSlot = Arc::new(Mutex::new(None));
        let action_slot = slot.clone();
        let pool = self.pool.clone();
        let lease_seconds = self.lease_seconds;
        let task_for_executor = task.clone();
        let action = move |action_claim: ClaimedTask, cancellation: CancellationToken| {
            let action_slot = action_slot.clone();
            let pool = pool.clone();
            async move {
                let renewal_cancel = cancellation.child_token();
                let renewal = tokio::spawn(renew_claim_until_cancelled(
                    pool,
                    action_claim.clone(),
                    renewal_cancel.clone(),
                    lease_seconds,
                ));
                let mut execution = tokio::spawn(executor(
                    task_for_executor,
                    action_claim,
                    cancellation.clone(),
                ));
                let result =
                    tokio::time::timeout(Duration::from_secs(timeout_seconds), &mut execution)
                        .await;
                renewal_cancel.cancel();
                let _ = renewal.await;
                match result {
                    Ok(Ok(Ok(value))) => {
                        *action_slot.lock().await = Some(Ok(value));
                        Ok(())
                    }
                    Ok(Ok(Err(error))) => {
                        let worker_error = WorkerFailure {
                            retryable: error.retryable,
                            message: error.message.clone(),
                        };
                        *action_slot.lock().await = Some(Err(error));
                        Err(worker_error)
                    }
                    Ok(Err(join_error)) if join_error.is_panic() => {
                        std::panic::resume_unwind(join_error.into_panic());
                    }
                    Ok(Err(_)) => Err(WorkerFailure::permanent("scheduler_executor_aborted")),
                    Err(_) => {
                        execution.abort();
                        let _ = execution.await;
                        let error = ExecutionFailure::retryable(
                            "scheduler_timeout",
                            "scheduler task exceeded its execution timeout",
                        );
                        *action_slot.lock().await = Some(Err(error.clone()));
                        Err(WorkerFailure {
                            retryable: true,
                            message: error.message,
                        })
                    }
                }
            }
        };
        self.runtime
            .spawn_claimed(claim.clone(), action)
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        let report = self
            .runtime
            .join(&task_id)
            .await
            .ok_or_else(|| anyhow!("scheduler_worker_join_missing"))?;
        let (persisted, requeued) = self.persist_report(&task, &claim, &report, slot).await?;
        Ok(Some(SchedulerWorkerReport {
            task_id,
            attempt: claim.attempt,
            outcome: report.outcome,
            persisted,
            requeued,
        }))
    }

    pub async fn shutdown(&self, grace: Duration) -> Vec<WorkerReport> {
        self.runtime.shutdown(grace).await
    }

    async fn persist_report(
        &self,
        task: &SchedulerTaskExecution,
        claim: &ClaimedTask,
        report: &WorkerReport,
        slot: ExecutionSlot,
    ) -> Result<(bool, bool)> {
        let execution = slot.lock().await.take();
        match &report.outcome {
            WorkerOutcome::Succeeded => {
                let result = execution.and_then(Result::ok);
                let input = SchedulerTaskCompletionInput {
                    completion: SchedulerClaimCompletion::Succeeded,
                    result,
                    error_code: None,
                    error_message: None,
                };
                let persisted = db::complete_scheduler_task_with_result(
                    &self.pool,
                    &claim.task_id,
                    &claim.worker_id,
                    claim.fencing_token,
                    &input,
                )
                .await?;
                Ok((persisted, false))
            }
            WorkerOutcome::Failed(worker_error) => {
                let failure = execution.and_then(Result::err).unwrap_or_else(|| {
                    ExecutionFailure::retryable(
                        "scheduler_worker_failed",
                        worker_error.message.clone(),
                    )
                });
                if worker_error.retryable
                    && db::requeue_scheduler_task(
                        &self.pool,
                        &claim.task_id,
                        &claim.worker_id,
                        claim.fencing_token,
                        task.retry_limit.max(1),
                        Some(&failure.code),
                        Some(&failure.message),
                    )
                    .await?
                {
                    return Ok((true, true));
                }
                let input = SchedulerTaskCompletionInput {
                    completion: SchedulerClaimCompletion::Failed,
                    result: None,
                    error_code: Some(failure.code),
                    error_message: Some(failure.message),
                };
                let persisted = db::complete_scheduler_task_with_result(
                    &self.pool,
                    &claim.task_id,
                    &claim.worker_id,
                    claim.fencing_token,
                    &input,
                )
                .await?;
                Ok((persisted, false))
            }
            WorkerOutcome::Cancelled => {
                let input = SchedulerTaskCompletionInput {
                    completion: SchedulerClaimCompletion::Cancelled,
                    result: None,
                    error_code: Some("scheduler_cancelled".to_owned()),
                    error_message: Some("scheduler task cancelled".to_owned()),
                };
                let persisted = db::complete_scheduler_task_with_result(
                    &self.pool,
                    &claim.task_id,
                    &claim.worker_id,
                    claim.fencing_token,
                    &input,
                )
                .await?;
                Ok((persisted, false))
            }
            WorkerOutcome::Panicked | WorkerOutcome::Aborted => Ok((false, false)),
        }
    }
}

async fn renew_claim_until_cancelled(
    pool: PgPool,
    claim: ClaimedTask,
    cancellation: CancellationToken,
    lease_seconds: i64,
) {
    let delay_ms = (lease_seconds.saturating_mul(1_000) / 2).max(100) as u64;
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {
                match db::renew_scheduler_task(
                    &pool,
                    &claim.task_id,
                    &claim.worker_id,
                    claim.fencing_token,
                    lease_seconds,
                ).await {
                    Ok(true) => {}
                    Ok(false) | Err(_) => return,
                }
            }
        }
    }
}
