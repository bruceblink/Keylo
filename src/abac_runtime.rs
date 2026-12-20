//! K5 runtime policy adapters.
//!
//! This module turns already verified authorization context into typed ABAC
//! attributes. It does not extract attributes from HTTP or PostgreSQL. The
//! caller remains responsible for live identity, grant, and tenant checks.

use crate::abac_policy::{
    AttributeValue, Attributes, Decision, EvaluationBudget, EvaluationOutcome, Expr, Policy,
};

/// Evaluate whether a customer-support operation is present in the live grant.
///
/// The grant and its operation list have already been validated by the
/// customer-support database boundary. ABAC adds a typed, fail-closed check so
/// later callers cannot accidentally treat a missing operation as allowed.
pub fn evaluate_customer_support_operation(
    granted_operations: &[String],
    requested_operation: &str,
) -> EvaluationOutcome {
    let policy = Policy::new(
        "k5.customer_support.operation",
        vec![],
        vec![Expr::SetContains {
            attribute: "grant.operations".to_owned(),
            value: requested_operation.to_owned(),
        }],
    )
    .expect("static customer-support ABAC policy must be valid");
    let attributes = Attributes::new().with(
        "grant.operations",
        AttributeValue::string_set(granted_operations.iter().cloned()),
    );
    policy.evaluate(&attributes, EvaluationBudget::default())
}

/// Return whether the ABAC decision allows the operation.
pub fn allows_customer_support_operation(
    granted_operations: &[String],
    requested_operation: &str,
) -> bool {
    evaluate_customer_support_operation(granted_operations, requested_operation).decision
        == Decision::Allow
}
