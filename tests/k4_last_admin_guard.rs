//! K4 last-platform-admin guard acceptance.
//!
//! These tests exercise only the pure Rust decision function. They do not
//! connect to PostgreSQL and do not mutate role or user state.

use keylo::k4_admin_guard::{
    evaluate, Decision, GuardError, Operation, LAST_PLATFORM_ADMIN_REASON,
};

const OPERATIONS: [Operation; 2] = [Operation::RevokeRole, Operation::DeactivateUser];

#[test]
fn zero_active_administrators_is_invalid_for_both_operations() {
    for operation in OPERATIONS {
        assert_eq!(
            evaluate(0, false, operation),
            Err(GuardError::InvalidActiveAdminCount)
        );
        assert_eq!(
            evaluate(0, true, operation),
            Err(GuardError::InvalidActiveAdminCount)
        );
    }
    assert_eq!(
        GuardError::InvalidActiveAdminCount.to_string(),
        "active_admin_count_must_be_positive"
    );
}

#[test]
fn removing_the_only_active_administrator_is_rejected_with_stable_reason() {
    for operation in OPERATIONS {
        assert_eq!(
            evaluate(1, true, operation),
            Ok(Decision::Reject {
                reason: LAST_PLATFORM_ADMIN_REASON,
            })
        );
    }
}

#[test]
fn non_admin_target_is_allowed_when_one_administrator_remains() {
    for operation in OPERATIONS {
        assert_eq!(evaluate(1, false, operation), Ok(Decision::Allow));
    }
}

#[test]
fn administrator_target_is_allowed_when_another_administrator_remains() {
    for operation in OPERATIONS {
        assert_eq!(evaluate(2, true, operation), Ok(Decision::Allow));
        assert_eq!(evaluate(u32::MAX, true, operation), Ok(Decision::Allow));
    }
}

#[test]
fn non_admin_target_is_allowed_with_multiple_administrators() {
    for operation in OPERATIONS {
        assert_eq!(evaluate(2, false, operation), Ok(Decision::Allow));
    }
}
