use keylo::scheduler_backoff::{calculate_scheduler_backoff, SchedulerBackoffError};
use std::time::Duration;

const BASE: Duration = Duration::from_secs(2);
const MAX: Duration = Duration::from_secs(60);

#[test]
fn backoff_is_deterministic_for_same_task_and_attempt() {
    let first = calculate_scheduler_backoff("task-a", 3, BASE, MAX).expect("backoff must work");
    let second = calculate_scheduler_backoff("task-a", 3, BASE, MAX).expect("backoff must work");
    assert_eq!(first, second);
}

#[test]
fn backoff_grows_until_the_configured_cap() {
    let first = calculate_scheduler_backoff("task-a", 1, BASE, MAX).expect("backoff must work");
    let second = calculate_scheduler_backoff("task-a", 2, BASE, MAX).expect("backoff must work");
    let third = calculate_scheduler_backoff("task-a", 3, BASE, MAX).expect("backoff must work");
    let capped = calculate_scheduler_backoff("task-a", 20, BASE, MAX).expect("backoff must work");
    assert!(first >= BASE);
    assert!(second > first);
    assert!(third > second);
    assert_eq!(capped, MAX);
}

#[test]
fn different_tasks_receive_different_uncapped_jitter() {
    let values = (0..32)
        .map(|index| {
            calculate_scheduler_backoff(&format!("task-{index}"), 1, BASE, MAX)
                .expect("backoff must work")
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert!(values.len() > 1);
}

#[test]
fn invalid_backoff_inputs_fail_closed() {
    assert_eq!(
        calculate_scheduler_backoff("", 1, BASE, MAX),
        Err(SchedulerBackoffError::TaskIdInvalid)
    );
    assert_eq!(
        calculate_scheduler_backoff("task-a", 0, BASE, MAX),
        Err(SchedulerBackoffError::AttemptInvalid)
    );
    assert_eq!(
        calculate_scheduler_backoff("task-a", 1, Duration::ZERO, MAX),
        Err(SchedulerBackoffError::BaseZero)
    );
    assert_eq!(
        calculate_scheduler_backoff("task-a", 1, MAX, BASE),
        Err(SchedulerBackoffError::MaxBelowBase)
    );
}

#[test]
fn huge_attempts_remain_bounded() {
    let delay = calculate_scheduler_backoff("task-a", u32::MAX, BASE, MAX)
        .expect("huge attempts must not overflow");
    assert_eq!(delay, MAX);
}
