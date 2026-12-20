//! Fixed vectors for the K5 fail-closed ABAC evaluator.

use keylo::abac_policy::{
    AttributeValue, Attributes, Decision, DecisionReason, EvaluationBudget, EvaluationError,
    ExplainResult, Expr, Policy,
};
use std::collections::BTreeSet;

fn attrs() -> Attributes {
    Attributes::new()
        .with("tenant", AttributeValue::String("tenant-a".to_owned()))
        .with("active", AttributeValue::Bool(true))
        .with("age", AttributeValue::Integer(42))
        .with(
            "groups",
            AttributeValue::string_set(["engineering", "reviewers"]),
        )
}

#[test]
fn allows_when_typed_attributes_and_set_operations_match() {
    let policy = Policy::new(
        "k5.allow.engineering",
        vec![],
        vec![Expr::And(vec![
            Expr::Eq {
                attribute: "active".to_owned(),
                value: AttributeValue::Bool(true),
            },
            Expr::string_in("tenant", ["tenant-a", "tenant-b"]),
            Expr::SetContains {
                attribute: "groups".to_owned(),
                value: "engineering".to_owned(),
            },
            Expr::IntegerGte {
                attribute: "age".to_owned(),
                value: 18,
            },
        ])],
    )
    .expect("policy is valid");

    let outcome = policy.evaluate(&attrs(), EvaluationBudget::default());
    assert_eq!(outcome.decision, Decision::Allow);
    assert_eq!(outcome.reason, DecisionReason::AllowRuleMatched);
    assert!(outcome.steps_used >= 5);
    assert_eq!(outcome.explain.result, ExplainResult::Matched);
}

#[test]
fn deny_rules_have_priority_over_allow_rules() {
    let policy = Policy::new(
        "k5.deny.priority",
        vec![Expr::Eq {
            attribute: "tenant".to_owned(),
            value: AttributeValue::String("tenant-a".to_owned()),
        }],
        vec![Expr::Always],
    )
    .expect("policy is valid");

    let outcome = policy.evaluate(&attrs(), EvaluationBudget::default());
    assert_eq!(outcome.decision, Decision::Deny);
    assert_eq!(outcome.reason, DecisionReason::DenyRuleMatched);
    assert_eq!(outcome.explain.children.len(), 1);
}

#[test]
fn missing_attributes_and_type_errors_fail_closed_with_explanations() {
    let missing = Policy::new(
        "k5.missing",
        vec![],
        vec![Expr::Eq {
            attribute: "missing".to_owned(),
            value: AttributeValue::String("value".to_owned()),
        }],
    )
    .expect("policy is valid");
    let missing_outcome = missing.evaluate(&attrs(), EvaluationBudget::default());
    assert_eq!(missing_outcome.decision, Decision::Deny);
    assert!(matches!(
        missing_outcome.reason,
        DecisionReason::EvaluationError(EvaluationError::MissingAttribute { .. })
    ));

    let mismatch = Policy::new(
        "k5.type",
        vec![],
        vec![Expr::IntegerGt {
            attribute: "active".to_owned(),
            value: 0,
        }],
    )
    .expect("policy is valid");
    let mismatch_outcome = mismatch.evaluate(&attrs(), EvaluationBudget::default());
    assert_eq!(mismatch_outcome.decision, Decision::Deny);
    assert!(matches!(
        mismatch_outcome.reason,
        DecisionReason::EvaluationError(EvaluationError::TypeMismatch { .. })
    ));
}

#[test]
fn default_deny_and_set_intersection_are_deterministic() {
    let policy = Policy::new(
        "k5.default.deny",
        vec![],
        vec![Expr::set_intersects("groups", ["security", "operations"])],
    )
    .expect("policy is valid");
    let outcome = policy.evaluate(&attrs(), EvaluationBudget::default());
    assert_eq!(outcome.decision, Decision::Deny);
    assert_eq!(outcome.reason, DecisionReason::DefaultDeny);

    let mut values = BTreeSet::new();
    values.insert("engineering".to_owned());
    let matching = Policy::new(
        "k5.intersection",
        vec![],
        vec![Expr::SetIntersects {
            attribute: "groups".to_owned(),
            values,
        }],
    )
    .expect("policy is valid");
    assert_eq!(
        matching
            .evaluate(&attrs(), EvaluationBudget::default())
            .decision,
        Decision::Allow
    );
}

#[test]
fn step_and_depth_budgets_fail_closed() {
    let step_policy = Policy::new(
        "k5.step-budget",
        vec![],
        vec![Expr::And(vec![Expr::Always, Expr::Always])],
    )
    .expect("policy is valid");
    let step_outcome = step_policy.evaluate(
        &attrs(),
        EvaluationBudget::new(1, 8).expect("positive budget"),
    );
    assert_eq!(step_outcome.decision, Decision::Deny);
    assert!(matches!(
        step_outcome.reason,
        DecisionReason::EvaluationError(EvaluationError::StepBudgetExceeded { limit: 1 })
    ));

    let depth_policy = Policy::new(
        "k5.depth-budget",
        vec![],
        vec![Expr::Not(Box::new(Expr::Not(Box::new(Expr::Always))))],
    )
    .expect("policy is valid");
    let depth_outcome = depth_policy.evaluate(
        &attrs(),
        EvaluationBudget::new(16, 1).expect("positive budget"),
    );
    assert_eq!(depth_outcome.decision, Decision::Deny);
    assert!(matches!(
        depth_outcome.reason,
        DecisionReason::EvaluationError(EvaluationError::DepthBudgetExceeded { limit: 1 })
    ));
}

#[test]
fn policy_validation_rejects_empty_identifiers_and_budget() {
    let policy = Policy::new(
        "k5.invalid",
        vec![],
        vec![Expr::HasAttribute {
            attribute: " ".to_owned(),
        }],
    );
    assert!(matches!(policy, Err(EvaluationError::InvalidPolicy { .. })));
    assert!(matches!(
        EvaluationBudget::new(0, 1),
        Err(EvaluationError::InvalidBudget { .. })
    ));
}
