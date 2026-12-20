use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::FromRow;

/// Durable ownership state for one scheduler task instance.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct SchedulerClaim {
    pub task_id: String,
    pub worker_id: String,
    pub fencing_token: i64,
    pub lease_expires_at: NaiveDateTime,
    pub state: String,
    pub attempt: i32,
    pub last_error: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub completed_at: Option<NaiveDateTime>,
}

/// Terminal states accepted by a fenced completion write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerClaimCompletion {
    Succeeded,
    Failed,
    Cancelled,
}

impl SchedulerClaimCompletion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Fenced execution result written together with the scheduler task state.
#[derive(Debug, Clone, PartialEq)]
pub struct SchedulerTaskCompletionInput {
    pub completion: SchedulerClaimCompletion,
    pub result: Option<serde_json::Value>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}
