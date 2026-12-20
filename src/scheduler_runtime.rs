//! Runtime lifecycle coordination for persistent scheduler claims.
//!
//! The database scheduler owns task identity, fencing tokens, lease expiry,
//! retry counters, and idempotency records. This module only coordinates the
//! process-local runtime: bounded admission, cancellation, panic reporting,
//! recovery scan admission, and graceful shutdown.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::models::SchedulerClaim;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedTask {
    pub task_id: String,
    pub worker_id: String,
    pub fencing_token: i64,
    pub attempt: u32,
}

impl TryFrom<&SchedulerClaim> for ClaimedTask {
    type Error = RuntimeError;

    fn try_from(claim: &SchedulerClaim) -> Result<Self, Self::Error> {
        let task = Self {
            task_id: claim.task_id.clone(),
            worker_id: claim.worker_id.clone(),
            fencing_token: claim.fencing_token,
            attempt: u32::try_from(claim.attempt)
                .map_err(|_| RuntimeError::InvalidClaim("attempt must be positive"))?,
        };
        task.validate()?;
        Ok(task)
    }
}

impl ClaimedTask {
    pub fn new(
        task_id: impl Into<String>,
        worker_id: impl Into<String>,
        fencing_token: i64,
        attempt: u32,
    ) -> Result<Self, RuntimeError> {
        let task = Self {
            task_id: task_id.into(),
            worker_id: worker_id.into(),
            fencing_token,
            attempt,
        };
        task.validate()?;
        Ok(task)
    }

    fn validate(&self) -> Result<(), RuntimeError> {
        if self.task_id.trim().is_empty() || self.task_id.len() > 255 {
            return Err(RuntimeError::InvalidClaim("task id is invalid"));
        }
        if self.worker_id.trim().is_empty() || self.worker_id.len() > 255 {
            return Err(RuntimeError::InvalidClaim("worker id is invalid"));
        }
        if self.fencing_token < 1 {
            return Err(RuntimeError::InvalidClaim("fencing token must be positive"));
        }
        if self.attempt < 1 {
            return Err(RuntimeError::InvalidClaim("attempt must be positive"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCandidate {
    pub claim: ClaimedTask,
}

impl RecoveryCandidate {
    pub fn new(claim: ClaimedTask) -> Self {
        Self { claim }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySkip {
    pub task_id: String,
    pub error: RuntimeError,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub scanned: usize,
    pub scheduled: usize,
    pub skipped: Vec<RecoverySkip>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerFailure {
    pub retryable: bool,
    pub message: String,
}

impl WorkerFailure {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            retryable: true,
            message: message.into(),
        }
    }

    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            retryable: false,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerOutcome {
    Succeeded,
    Failed(WorkerFailure),
    Cancelled,
    Panicked,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerReport {
    pub claim: ClaimedTask,
    pub outcome: WorkerOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    InvalidClaim(&'static str),
    AlreadyRunning,
    AtCapacity,
    ShuttingDown,
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidClaim(message) => formatter.write_str(message),
            Self::AlreadyRunning => formatter.write_str("scheduler task is already running"),
            Self::AtCapacity => formatter.write_str("scheduler runtime capacity is full"),
            Self::ShuttingDown => formatter.write_str("scheduler runtime is shutting down"),
        }
    }
}

impl std::error::Error for RuntimeError {}

struct TaskEntry {
    claim: ClaimedTask,
    outer: JoinHandle<WorkerReport>,
    inner_abort: AbortHandle,
}

/// A thin process-local coordinator around Tokio tasks. Persistent scheduler
/// code must complete the claim with the same `fencing_token` after receiving
/// the report; this type never stores or invents idempotency state.
#[derive(Clone)]
pub struct SchedulerRuntime {
    cancellation: CancellationToken,
    permits: Arc<Semaphore>,
    tasks: Arc<Mutex<HashMap<String, TaskEntry>>>,
}

impl SchedulerRuntime {
    pub fn new(max_workers: usize) -> Result<Self, RuntimeError> {
        if max_workers == 0 {
            return Err(RuntimeError::InvalidClaim(
                "max_workers must be greater than zero",
            ));
        }
        Ok(Self {
            cancellation: CancellationToken::new(),
            permits: Arc::new(Semaphore::new(max_workers)),
            tasks: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    pub async fn spawn_claimed<F, Fut>(
        &self,
        claim: ClaimedTask,
        action: F,
    ) -> Result<(), RuntimeError>
    where
        F: FnOnce(ClaimedTask, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), WorkerFailure>> + Send + 'static,
    {
        claim.validate()?;
        if self.cancellation.is_cancelled() {
            return Err(RuntimeError::ShuttingDown);
        }

        let key = claim.task_id.clone();
        let mut tasks = self.tasks.lock().await;
        if self.cancellation.is_cancelled() {
            return Err(RuntimeError::ShuttingDown);
        }
        if tasks.contains_key(&key) {
            return Err(RuntimeError::AlreadyRunning);
        }
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| RuntimeError::AtCapacity)?;
        let task_cancellation = self.cancellation.child_token();
        let action_claim = claim.clone();
        let inner = tokio::spawn(action(action_claim, task_cancellation.clone()));
        let inner_abort = inner.abort_handle();
        let report_claim = claim.clone();
        let outer = tokio::spawn(async move {
            let _permit = permit;
            let result = inner.await;
            report_from_join(report_claim, result, task_cancellation.is_cancelled())
        });
        tasks.insert(
            key,
            TaskEntry {
                claim,
                outer,
                inner_abort,
            },
        );
        Ok(())
    }

    pub async fn join(&self, task_id: &str) -> Option<WorkerReport> {
        let entry = self.tasks.lock().await.remove(task_id)?;
        let claim = entry.claim.clone();
        Some(
            entry
                .outer
                .await
                .unwrap_or_else(|error| aborted_or_panicked_report(claim, error)),
        )
    }

    pub async fn shutdown(&self, grace: Duration) -> Vec<WorkerReport> {
        self.cancellation.cancel();
        let entries = self.tasks.lock().await.drain().collect::<Vec<_>>();
        let deadline = tokio::time::Instant::now() + grace;
        let mut reports = Vec::with_capacity(entries.len());
        for (_task_id, mut entry) in entries {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, &mut entry.outer).await {
                Ok(Ok(report)) => reports.push(report),
                Ok(Err(error)) => {
                    reports.push(aborted_or_panicked_report(entry.claim.clone(), error))
                }
                Err(_) => {
                    entry.inner_abort.abort();
                    entry.outer.abort();
                    let _ = entry.outer.await;
                    reports.push(WorkerReport {
                        claim: entry.claim,
                        outcome: WorkerOutcome::Aborted,
                    });
                }
            }
        }
        reports.sort_by(|left, right| left.claim.task_id.cmp(&right.claim.task_id));
        reports
    }

    pub async fn recover_scan<I, F, Fut>(&self, candidates: I, action: F) -> RecoveryReport
    where
        I: IntoIterator<Item = RecoveryCandidate>,
        F: Fn(ClaimedTask, CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), WorkerFailure>> + Send + 'static,
    {
        let action = Arc::new(action);
        let mut report = RecoveryReport::default();
        for candidate in candidates {
            report.scanned += 1;
            let task_id = candidate.claim.task_id.clone();
            let action_for_task = action.clone();
            let result = self
                .spawn_claimed(candidate.claim, move |claim, cancellation| {
                    action_for_task(claim, cancellation)
                })
                .await;
            match result {
                Ok(()) => report.scheduled += 1,
                Err(error) => report.skipped.push(RecoverySkip { task_id, error }),
            }
        }
        report
    }
}

fn report_from_join(
    claim: ClaimedTask,
    result: Result<Result<(), WorkerFailure>, JoinError>,
    cancellation_requested: bool,
) -> WorkerReport {
    let outcome = match result {
        Ok(Ok(())) => WorkerOutcome::Succeeded,
        Ok(Err(_error)) if cancellation_requested => WorkerOutcome::Cancelled,
        Ok(Err(error)) => WorkerOutcome::Failed(error),
        Err(error) if error.is_cancelled() && cancellation_requested => WorkerOutcome::Cancelled,
        Err(error) if error.is_cancelled() => WorkerOutcome::Aborted,
        Err(_) => WorkerOutcome::Panicked,
    };
    WorkerReport { claim, outcome }
}

fn aborted_or_panicked_report(claim: ClaimedTask, error: JoinError) -> WorkerReport {
    let outcome = if error.is_cancelled() {
        WorkerOutcome::Aborted
    } else {
        WorkerOutcome::Panicked
    };
    WorkerReport { claim, outcome }
}

#[cfg(test)]
mod tests {
    use super::{ClaimedTask, RecoveryCandidate, SchedulerRuntime, WorkerFailure, WorkerOutcome};
    use crate::models::SchedulerClaim;
    use chrono::NaiveDateTime;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    fn claim(task_id: &str) -> ClaimedTask {
        ClaimedTask::new(task_id, "worker-a", 7, 2).expect("claim")
    }

    #[test]
    fn persistent_claim_conversion_preserves_fencing_fields() {
        let persisted = SchedulerClaim {
            task_id: "persisted".to_owned(),
            worker_id: "worker-a".to_owned(),
            fencing_token: 11,
            lease_expires_at: NaiveDateTime::MIN,
            state: "claimed".to_owned(),
            attempt: 4,
            last_error: None,
            created_at: NaiveDateTime::MIN,
            updated_at: NaiveDateTime::MIN,
            completed_at: None,
        };
        let runtime_claim = ClaimedTask::try_from(&persisted).expect("runtime claim");
        assert_eq!(runtime_claim.task_id, "persisted");
        assert_eq!(runtime_claim.fencing_token, 11);
        assert_eq!(runtime_claim.attempt, 4);
    }

    #[tokio::test]
    async fn recovery_scan_forwards_persistent_fencing_claim() {
        let runtime = SchedulerRuntime::new(2).expect("runtime");
        let seen_token = Arc::new(std::sync::Mutex::new(None));
        let seen_token_for_worker = seen_token.clone();
        let report = runtime
            .recover_scan(
                [RecoveryCandidate::new(claim("recover"))],
                move |claim, _| {
                    let seen_token = seen_token_for_worker.clone();
                    async move {
                        *seen_token.lock().expect("token lock") = Some(claim.fencing_token);
                        Ok(())
                    }
                },
            )
            .await;
        assert_eq!(report.scanned, 1);
        assert_eq!(report.scheduled, 1);
        let result = runtime.join("recover").await.expect("report");
        assert_eq!(result.outcome, WorkerOutcome::Succeeded);
        assert_eq!(*seen_token.lock().expect("token lock"), Some(7));
    }

    #[tokio::test]
    async fn panic_is_reported_without_detaching_the_task() {
        let runtime = SchedulerRuntime::new(1).expect("runtime");
        runtime
            .spawn_claimed(claim("panic"), |_, _| async move {
                panic!("synthetic worker panic");
                #[allow(unreachable_code)]
                Ok::<(), WorkerFailure>(())
            })
            .await
            .expect("spawn");
        let result = runtime.join("panic").await.expect("report");
        assert_eq!(result.outcome, WorkerOutcome::Panicked);
    }

    #[tokio::test]
    async fn shutdown_cancels_and_reaps_cooperative_worker() {
        let runtime = SchedulerRuntime::new(1).expect("runtime");
        let started = Arc::new(Notify::new());
        let started_for_worker = started.clone();
        runtime
            .spawn_claimed(claim("cancel"), move |_, cancellation| {
                let started = started_for_worker.clone();
                async move {
                    started.notify_one();
                    cancellation.cancelled().await;
                    Err(WorkerFailure::new("cancelled"))
                }
            })
            .await
            .expect("spawn");
        started.notified().await;
        let reports = runtime.shutdown(Duration::from_secs(1)).await;
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].outcome, WorkerOutcome::Cancelled);
    }

    #[tokio::test]
    async fn shutdown_aborts_non_cooperative_worker() {
        let runtime = SchedulerRuntime::new(1).expect("runtime");
        runtime
            .spawn_claimed(claim("abort"), |_, _| async move {
                std::future::pending::<Result<(), WorkerFailure>>().await
            })
            .await
            .expect("spawn");
        let reports = runtime.shutdown(Duration::from_millis(1)).await;
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].outcome, WorkerOutcome::Aborted);
    }

    #[tokio::test]
    async fn recovery_scan_skips_duplicate_running_claim() {
        let runtime = SchedulerRuntime::new(1).expect("runtime");
        let gate = CancellationToken::new();
        runtime
            .spawn_claimed(claim("duplicate"), {
                let gate = gate.clone();
                move |_, _| {
                    let gate = gate.clone();
                    async move {
                        gate.cancelled().await;
                        Ok(())
                    }
                }
            })
            .await
            .expect("spawn");
        let report = runtime
            .recover_scan([RecoveryCandidate::new(claim("duplicate"))], |_, _| async {
                Ok(())
            })
            .await;
        assert_eq!(report.scanned, 1);
        assert_eq!(report.scheduled, 0);
        assert_eq!(report.skipped[0].error, super::RuntimeError::AlreadyRunning);
        gate.cancel();
        let _ = runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn admission_is_bounded_and_shutdown_rejects_new_claims() {
        let runtime = SchedulerRuntime::new(1).expect("runtime");
        let started = Arc::new(Notify::new());
        let started_for_worker = started.clone();
        runtime
            .spawn_claimed(claim("capacity-a"), move |_, cancellation| {
                let started = started_for_worker.clone();
                async move {
                    started.notify_one();
                    cancellation.cancelled().await;
                    Ok(())
                }
            })
            .await
            .expect("first spawn");
        started.notified().await;
        let error = runtime
            .spawn_claimed(claim("capacity-b"), |_, _| async { Ok(()) })
            .await
            .expect_err("capacity must be bounded");
        assert_eq!(error, super::RuntimeError::AtCapacity);
        let reports = runtime.shutdown(Duration::from_secs(1)).await;
        assert_eq!(reports.len(), 1);
        let error = runtime
            .spawn_claimed(claim("after-shutdown"), |_, _| async { Ok(()) })
            .await
            .expect_err("shutdown must reject new claims");
        assert_eq!(error, super::RuntimeError::ShuttingDown);
    }
}
