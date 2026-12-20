use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

pub const SCHEDULER_STATUS_QUEUED: &str = "queued";
pub const SCHEDULER_STATUS_RUNNING: &str = "running";
pub const SCHEDULER_STATUS_SUCCEEDED: &str = "succeeded";
pub const SCHEDULER_STATUS_FAILED: &str = "failed";
pub const SCHEDULER_STATUS_CANCELLED: &str = "cancelled";
pub const MAX_SCHEDULER_INPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq)]
pub struct SchedulerTaskCatalogEntry {
    pub task_type: String,
    pub version: i32,
    pub enabled: bool,
    pub input_schema: serde_json::Value,
    pub retry_limit: i32,
    pub timeout_seconds: i32,
    pub cancellation_policy: String,
    pub idempotency_policy: String,
    pub description: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// Public task state. Input and result payloads are intentionally excluded.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq)]
pub struct SchedulerTaskSummary {
    pub id: String,
    pub task_type: String,
    pub task_version: i32,
    pub status: String,
    pub attempts: i32,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_by: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub cancelled_at: Option<NaiveDateTime>,
}

/// Internal task data passed to one worker execution. The input is never
/// included in public task summaries or audit details.
#[derive(Debug, Clone, sqlx::FromRow, PartialEq)]
pub struct SchedulerTaskExecution {
    pub id: String,
    pub task_type: String,
    pub task_version: i32,
    pub input: serde_json::Value,
    pub status: String,
    pub attempts: i32,
    pub idempotency_key: Option<String>,
    pub retry_limit: i32,
    pub timeout_seconds: i32,
    pub cancellation_policy: String,
}

#[derive(Debug, Deserialize)]
pub struct EnqueueSchedulerTaskRequest {
    pub task_type: String,
    pub input: serde_json::Value,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnqueueSchedulerTaskResult {
    pub task: SchedulerTaskSummary,
    pub idempotent: bool,
}
