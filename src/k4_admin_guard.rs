//! K4 last-platform-admin protection.
//!
//! This module is a pure decision function. It does not query PostgreSQL,
//! mutate roles or users, or perform authorization for the caller.

use std::fmt;

/// The administrative operation that may remove an administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Remove a role binding from the target.
    RevokeRole,
    /// Disable the target user account.
    DeactivateUser,
}

/// Stable reason returned when an operation would remove the last platform
/// administrator.
pub const LAST_PLATFORM_ADMIN_REASON: &str = "last_platform_admin";

/// The result of the last-platform-admin policy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The operation preserves at least one active platform administrator.
    Allow,
    /// The operation would remove the last active platform administrator.
    Reject { reason: &'static str },
}

/// Invalid input to the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    /// The caller supplied a state with no active platform administrators.
    InvalidActiveAdminCount,
}

impl fmt::Display for GuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidActiveAdminCount => {
                formatter.write_str("active_admin_count_must_be_positive")
            }
        }
    }
}

impl std::error::Error for GuardError {}

/// Evaluate whether removing a role or deactivating a user preserves an
/// active platform administrator.
///
/// A zero count is invalid input and returns [`GuardError`]. A target that is
/// the only active administrator is rejected with the stable
/// [`LAST_PLATFORM_ADMIN_REASON`] reason. The operation is accepted when the
/// target is not an administrator or when more than one administrator is
/// active. Both operations use the same invariant, but the explicit operation
/// argument keeps call sites auditable and prevents accidental omission of the
/// guard for one of the two destructive actions.
pub fn evaluate(
    active_admin_count: u32,
    target_is_admin: bool,
    operation: Operation,
) -> Result<Decision, GuardError> {
    if active_admin_count == 0 {
        return Err(GuardError::InvalidActiveAdminCount);
    }

    match operation {
        Operation::RevokeRole | Operation::DeactivateUser if active_admin_count == 1 => {
            if target_is_admin {
                return Ok(Decision::Reject {
                    reason: LAST_PLATFORM_ADMIN_REASON,
                });
            }
        }
        Operation::RevokeRole | Operation::DeactivateUser => {}
    }

    Ok(Decision::Allow)
}
