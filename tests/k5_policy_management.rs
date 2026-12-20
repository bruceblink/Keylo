//! K5 typed policy-management service vectors.

use keylo::abac_policy::{AttributeValue, Attributes, Decision, EvaluationBudget, Expr, Policy};
use keylo::abac_policy_service::{
    PolicyManagementActor, PolicyManagementError, PolicyManagementRequest,
    PolicyManagementResponse, PolicyManagementService, POLICY_EVALUATE_PERMISSION,
    POLICY_PUBLISH_PERMISSION, POLICY_ROLLBACK_PERMISSION, POLICY_SIMULATE_PERMISSION,
    POLICY_VALIDATE_PERMISSION, POLICY_WRITE_PERMISSION,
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
    .expect("policy must be valid")
}

fn actor(permission: &'static str) -> PolicyManagementActor {
    PolicyManagementActor::from_permissions([permission])
}

fn draft_version(response: PolicyManagementResponse) -> u64 {
    match response {
        PolicyManagementResponse::DraftCreated { version } => version,
        response => panic!("unexpected response: {response:?}"),
    }
}

#[test]
fn rejects_missing_permission_before_lifecycle_mutation() {
    let mut service = PolicyManagementService::new("k5.management").unwrap();
    let error = service
        .handle(
            &PolicyManagementActor::default(),
            PolicyManagementRequest::CreateDraft {
                policy: policy("k5.management", "subject.active"),
            },
        )
        .expect_err("write permission must be required");
    assert_eq!(
        error,
        PolicyManagementError::PermissionDenied {
            permission: POLICY_WRITE_PERMISSION,
        }
    );
    assert_eq!(service.published_version(), None);
}

#[test]
fn revoked_publish_permission_denies_follow_up_without_mutating_catalog() {
    let mut service = PolicyManagementService::new("k5.revocation").unwrap();
    let version = draft_version(
        service
            .handle(
                &actor(POLICY_WRITE_PERMISSION),
                PolicyManagementRequest::CreateDraft {
                    policy: policy("k5.revocation", "subject.active"),
                },
            )
            .unwrap(),
    );

    let revoked = service
        .handle(
            &PolicyManagementActor::default(),
            PolicyManagementRequest::Publish { version },
        )
        .expect_err("revoked publish permission must deny the follow-up request");
    assert_eq!(
        revoked,
        PolicyManagementError::PermissionDenied {
            permission: POLICY_PUBLISH_PERMISSION,
        }
    );
    assert_eq!(service.published_version(), None);
    assert_eq!(
        service
            .handle(
                &actor(POLICY_PUBLISH_PERMISSION),
                PolicyManagementRequest::Publish { version },
            )
            .unwrap(),
        PolicyManagementResponse::Published { version }
    );
}

#[test]
fn validates_simulates_and_publishes_with_typed_responses() {
    let mut service = PolicyManagementService::new("k5.management").unwrap();
    let validate = service
        .handle(
            &actor(POLICY_VALIDATE_PERMISSION),
            PolicyManagementRequest::Validate {
                policy: policy("k5.management", "subject.active"),
            },
        )
        .unwrap();
    assert_eq!(
        validate,
        PolicyManagementResponse::Validated {
            policy_id: "k5.management".to_owned(),
        }
    );

    let version = draft_version(
        service
            .handle(
                &actor(POLICY_WRITE_PERMISSION),
                PolicyManagementRequest::CreateDraft {
                    policy: policy("k5.management", "subject.active"),
                },
            )
            .unwrap(),
    );
    let attributes = Attributes::new().with("subject.active", AttributeValue::Bool(true));
    let simulated = service
        .handle(
            &actor(POLICY_SIMULATE_PERMISSION),
            PolicyManagementRequest::Simulate {
                version,
                attributes: attributes.clone(),
                budget: EvaluationBudget::default(),
            },
        )
        .unwrap();
    match simulated {
        PolicyManagementResponse::Simulated {
            version: actual,
            outcome,
        } => {
            assert_eq!(actual, version);
            assert_eq!(outcome.decision, Decision::Allow);
        }
        response => panic!("unexpected response: {response:?}"),
    }
    assert_eq!(
        service
            .handle(
                &actor(POLICY_PUBLISH_PERMISSION),
                PolicyManagementRequest::Publish { version },
            )
            .unwrap(),
        PolicyManagementResponse::Published { version }
    );
    match service
        .handle(
            &actor(POLICY_EVALUATE_PERMISSION),
            PolicyManagementRequest::EvaluatePublished {
                attributes,
                budget: EvaluationBudget::default(),
            },
        )
        .unwrap()
    {
        PolicyManagementResponse::EvaluatedPublished {
            version: actual,
            outcome,
        } => {
            assert_eq!(actual, version);
            assert_eq!(outcome.decision, Decision::Allow);
        }
        response => panic!("unexpected response: {response:?}"),
    }
}

#[test]
fn rollback_requires_permission_and_restores_previous_version() {
    let mut service = PolicyManagementService::new("k5.management").unwrap();
    let write_actor = actor(POLICY_WRITE_PERMISSION);
    let first = draft_version(
        service
            .handle(
                &write_actor,
                PolicyManagementRequest::CreateDraft {
                    policy: policy("k5.management", "subject.active"),
                },
            )
            .unwrap(),
    );
    service
        .handle(
            &actor(POLICY_PUBLISH_PERMISSION),
            PolicyManagementRequest::Publish { version: first },
        )
        .unwrap();
    let second = draft_version(
        service
            .handle(
                &write_actor,
                PolicyManagementRequest::CreateDraft {
                    policy: policy("k5.management", "subject.owner"),
                },
            )
            .unwrap(),
    );
    service
        .handle(
            &actor(POLICY_PUBLISH_PERMISSION),
            PolicyManagementRequest::Publish { version: second },
        )
        .unwrap();
    let denied = service
        .handle(
            &PolicyManagementActor::default(),
            PolicyManagementRequest::Rollback { version: first },
        )
        .expect_err("rollback permission must be required");
    assert_eq!(
        denied,
        PolicyManagementError::PermissionDenied {
            permission: POLICY_ROLLBACK_PERMISSION,
        }
    );
    assert_eq!(
        service
            .handle(
                &actor(POLICY_ROLLBACK_PERMISSION),
                PolicyManagementRequest::Rollback { version: first },
            )
            .unwrap(),
        PolicyManagementResponse::RolledBack { version: first }
    );
}
