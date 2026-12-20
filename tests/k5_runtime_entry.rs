//! K5 runtime ABAC entry checks.

use keylo::abac_policy::Decision;
use keylo::abac_runtime::{allows_customer_support_operation, evaluate_customer_support_operation};

#[test]
fn customer_support_operation_abac_allows_granted_operation() {
    let operations = vec!["organization.read".to_owned(), "resource.read".to_owned()];
    let outcome = evaluate_customer_support_operation(&operations, "resource.read");
    assert_eq!(outcome.decision, Decision::Allow);
}

#[test]
fn customer_support_operation_abac_denies_missing_operation() {
    let operations = vec!["organization.read".to_owned()];
    let outcome = evaluate_customer_support_operation(&operations, "resource.write");
    assert_eq!(outcome.decision, Decision::Deny);
    assert!(!allows_customer_support_operation(
        &operations,
        "resource.write"
    ));
}

#[test]
fn customer_support_operation_abac_denies_empty_operation_set() {
    let outcome = evaluate_customer_support_operation(&[], "organization.read");
    assert_eq!(outcome.decision, Decision::Deny);
}
