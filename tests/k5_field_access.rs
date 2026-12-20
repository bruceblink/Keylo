//! K5 field-level access and redaction vectors.

use keylo::abac_field_access::{
    FieldAccessRequest, FieldAction, FieldCatalog, FieldRule, REDACTED_VALUE,
};
use keylo::abac_policy::{AttributeValue, Attributes, EvaluationBudget, Expr, Policy};

fn policy(id: &str, attribute: &str, value: bool) -> Policy {
    Policy::new(
        id,
        vec![Expr::Eq {
            attribute: "subject.suspended".to_owned(),
            value: AttributeValue::Bool(true),
        }],
        vec![Expr::Eq {
            attribute: attribute.to_owned(),
            value: AttributeValue::Bool(value),
        }],
    )
    .expect("policy must be valid")
}

fn catalog() -> FieldCatalog {
    let read = policy("field.email.read", "subject.can_read_email", true);
    let write = policy("field.email.write", "subject.can_write_email", true);
    let reveal = policy("field.email.reveal", "subject.can_reveal_email", true);
    let mut catalog = FieldCatalog::new();
    catalog
        .insert(
            FieldRule::new("email", true, read, write, Some(reveal)).expect("rule must be valid"),
        )
        .unwrap();
    catalog
        .insert(
            FieldRule::new(
                "display_name",
                false,
                policy("field.name.read", "subject.can_read_name", true),
                policy("field.name.write", "subject.can_write_name", true),
                None,
            )
            .expect("rule must be valid"),
        )
        .unwrap();
    catalog
}

fn attributes() -> Attributes {
    Attributes::new()
        .with("subject.suspended", AttributeValue::Bool(false))
        .with("subject.can_read_email", AttributeValue::Bool(true))
        .with("subject.can_write_email", AttributeValue::Bool(true))
        .with("subject.can_reveal_email", AttributeValue::Bool(false))
        .with("subject.can_read_name", AttributeValue::Bool(true))
        .with("subject.can_write_name", AttributeValue::Bool(false))
}

#[test]
fn allows_read_and_write_and_redacts_sensitive_value_without_reveal() {
    let catalog = catalog();
    let attributes = attributes();
    let read = catalog
        .evaluate(FieldAccessRequest {
            field: "email",
            action: FieldAction::Read,
            value: Some("person@example.test"),
            attributes: &attributes,
            budget: EvaluationBudget::default(),
        })
        .unwrap();
    assert!(read.allowed);
    assert!(read.redacted);
    assert_eq!(read.value.as_deref(), Some(REDACTED_VALUE));

    let write = catalog
        .evaluate(FieldAccessRequest {
            field: "email",
            action: FieldAction::Write,
            value: None,
            attributes: &attributes,
            budget: EvaluationBudget::default(),
        })
        .unwrap();
    assert!(write.allowed);
    assert!(!write.redacted);
}

#[test]
fn reveal_policy_returns_sensitive_value_only_when_allowed() {
    let catalog = catalog();
    let attributes = attributes().with("subject.can_reveal_email", AttributeValue::Bool(true));
    let decision = catalog
        .evaluate(FieldAccessRequest {
            field: "email",
            action: FieldAction::Read,
            value: Some("person@example.test"),
            attributes: &attributes,
            budget: EvaluationBudget::default(),
        })
        .unwrap();
    assert!(decision.allowed);
    assert!(!decision.redacted);
    assert_eq!(decision.value.as_deref(), Some("person@example.test"));
}

#[test]
fn deny_priority_and_missing_attributes_fail_closed_without_value() {
    let catalog = catalog();
    let suspended = attributes().with("subject.suspended", AttributeValue::Bool(true));
    let denied = catalog
        .evaluate(FieldAccessRequest {
            field: "email",
            action: FieldAction::Read,
            value: Some("secret@example.test"),
            attributes: &suspended,
            budget: EvaluationBudget::default(),
        })
        .unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.value, None);

    let missing = Attributes::new().with("subject.suspended", AttributeValue::Bool(false));
    let denied = catalog
        .evaluate(FieldAccessRequest {
            field: "display_name",
            action: FieldAction::Read,
            value: Some("Alice"),
            attributes: &missing,
            budget: EvaluationBudget::default(),
        })
        .unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.value, None);
}

#[test]
fn write_policy_denies_without_permission_and_unknown_field_fails() {
    let catalog = catalog();
    let attributes = attributes();
    let denied = catalog
        .evaluate(FieldAccessRequest {
            field: "display_name",
            action: FieldAction::Write,
            value: None,
            attributes: &attributes,
            budget: EvaluationBudget::default(),
        })
        .unwrap();
    assert!(!denied.allowed);
    assert!(catalog
        .evaluate(FieldAccessRequest {
            field: "missing",
            action: FieldAction::Read,
            value: Some("secret"),
            attributes: &attributes,
            budget: EvaluationBudget::default(),
        })
        .is_err());
}
