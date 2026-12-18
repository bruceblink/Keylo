use keylo::db::security_state_timeout_budget;
use std::time::Duration;

#[test]
fn postgres_security_state_timeout_budget_is_stable() {
    let budget = security_state_timeout_budget();
    assert_eq!(budget.acquire, Duration::from_secs(1));
    assert_eq!(budget.lock, Duration::from_secs(1));
    assert_eq!(budget.statement, Duration::from_secs(3));
    assert!(budget.acquire <= budget.lock);
    assert!(budget.lock <= budget.statement);
}
