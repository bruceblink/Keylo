//! K5 policy version lifecycle and simulation vectors.

use keylo::abac_policy::{AttributeValue, Attributes, Decision, EvaluationBudget, Expr, Policy};
use keylo::abac_policy_lifecycle::{
    PolicyLifecycleError, PolicyVersionCatalog, PolicyVersionState,
};

fn policy(id: &str, attribute: &str) -> Policy {
    Policy::new(
        id,
        vec![],
        vec![Expr::Eq {
            attribute: attribute.to_owned(),
            value: AttributeValue::Bool(true),
        }],
    )
    .expect("test policy must be valid")
}

#[test]
fn publishes_and_rolls_back_versions_deterministically() {
    let mut catalog = PolicyVersionCatalog::new("k5.lifecycle").expect("catalog");
    let first = catalog
        .create_draft(policy("k5.lifecycle", "subject.active"))
        .unwrap();
    let second = catalog
        .create_draft(policy("k5.lifecycle", "subject.owner"))
        .unwrap();
    catalog.publish(first).unwrap();
    assert_eq!(catalog.published_version(), Some(first));
    catalog.publish(second).unwrap();
    assert_eq!(
        catalog.get(first).unwrap().state,
        PolicyVersionState::RolledBack
    );
    assert_eq!(catalog.published_version(), Some(second));
    catalog.rollback(first).unwrap();
    assert_eq!(
        catalog.get(second).unwrap().state,
        PolicyVersionState::RolledBack
    );
    assert_eq!(catalog.published_version(), Some(first));
}

#[test]
fn rejects_invalid_transitions_without_mutating_state() {
    let mut catalog = PolicyVersionCatalog::new("k5.lifecycle").unwrap();
    let version = catalog
        .create_draft(policy("k5.lifecycle", "subject.active"))
        .unwrap();
    assert!(matches!(
        catalog.rollback(version),
        Err(PolicyLifecycleError::InvalidTransition {
            operation: "rollback",
            ..
        })
    ));
    assert_eq!(
        catalog.get(version).unwrap().state,
        PolicyVersionState::Draft
    );
    assert!(matches!(
        catalog.publish(999),
        Err(PolicyLifecycleError::UnknownVersion(999))
    ));
    assert_eq!(catalog.published_version(), None);
}

#[test]
fn simulation_and_published_evaluation_return_deterministic_explanations() {
    let mut catalog = PolicyVersionCatalog::new("k5.lifecycle").unwrap();
    let version = catalog
        .create_draft(policy("k5.lifecycle", "subject.active"))
        .unwrap();
    catalog.publish(version).unwrap();
    let attributes = Attributes::new().with("subject.active", AttributeValue::Bool(true));
    let outcome = catalog
        .evaluate_published(&attributes, EvaluationBudget::default())
        .unwrap();
    assert_eq!(outcome.decision, Decision::Allow);
    assert_eq!(
        catalog
            .simulate(version, &attributes, EvaluationBudget::default())
            .unwrap(),
        outcome
    );
    let denied = catalog
        .simulate(version, &Attributes::new(), EvaluationBudget::default())
        .unwrap();
    assert_eq!(denied.decision, Decision::Deny);
}
