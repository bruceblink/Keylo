//! Deterministic retry backoff for persistent scheduler tasks.
//!
//! The helper is intentionally process independent. It derives a bounded
//! positive jitter from the task identifier and attempt number instead of
//! reading a random source. The scheduler database remains responsible for
//! persisting the resulting next-attempt time.

use std::{fmt, time::Duration};

/// Errors returned when a scheduler backoff policy is invalid.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SchedulerBackoffError {
    TaskIdInvalid,
    AttemptInvalid,
    BaseZero,
    MaxBelowBase,
}

impl fmt::Display for SchedulerBackoffError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TaskIdInvalid => "scheduler_backoff_task_id_invalid",
            Self::AttemptInvalid => "scheduler_backoff_attempt_invalid",
            Self::BaseZero => "scheduler_backoff_base_zero",
            Self::MaxBelowBase => "scheduler_backoff_max_below_base",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for SchedulerBackoffError {}

/// Calculate one bounded exponential retry delay with deterministic jitter.
///
/// `attempt` starts at one. The exponential component doubles until `max` is
/// reached. Jitter is a non-negative value of at most 25% of `base`; this
/// keeps consecutive uncapped attempts ordered while spreading tasks that
/// share the same retry schedule. The result is stable for the same inputs.
pub fn calculate_scheduler_backoff(
    task_id: &str,
    attempt: u32,
    base: Duration,
    max: Duration,
) -> Result<Duration, SchedulerBackoffError> {
    validate_inputs(task_id, attempt, base, max)?;
    let exponential = exponential_delay(attempt, base, max);
    if exponential >= max {
        return Ok(max);
    }
    let jitter = deterministic_jitter(task_id, attempt, base);
    Ok(exponential.saturating_add(jitter).min(max))
}

fn validate_inputs(
    task_id: &str,
    attempt: u32,
    base: Duration,
    max: Duration,
) -> Result<(), SchedulerBackoffError> {
    if task_id.trim().is_empty() || task_id.len() > 255 {
        return Err(SchedulerBackoffError::TaskIdInvalid);
    }
    if attempt == 0 {
        return Err(SchedulerBackoffError::AttemptInvalid);
    }
    if base.is_zero() {
        return Err(SchedulerBackoffError::BaseZero);
    }
    if max < base {
        return Err(SchedulerBackoffError::MaxBelowBase);
    }
    Ok(())
}

fn exponential_delay(attempt: u32, base: Duration, max: Duration) -> Duration {
    let mut delay = base;
    for _ in 1..attempt {
        let Some(next) = delay.checked_mul(2) else {
            return max;
        };
        delay = next.min(max);
        if delay >= max {
            return max;
        }
    }
    delay
}

fn deterministic_jitter(task_id: &str, attempt: u32, base: Duration) -> Duration {
    let span = base.as_nanos() / 4;
    if span == 0 {
        return Duration::ZERO;
    }
    let hash = stable_hash(task_id, attempt);
    let nanos = (u128::from(hash) % (span + 1)).min(u128::from(u64::MAX));
    Duration::from_nanos(nanos as u64)
}

fn stable_hash(task_id: &str, attempt: u32) -> u64 {
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in task_id
        .as_bytes()
        .iter()
        .copied()
        .chain(attempt.to_le_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3_u64);
    }
    hash
}
