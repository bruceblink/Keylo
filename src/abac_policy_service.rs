//! K5 typed policy-management service.
//!
//! This service provides a deterministic request/response boundary around the
//! in-memory policy-version catalog. It does not persist policies or extract
//! identity attributes. Callers must provide a verified actor permission set.

use crate::abac_policy::{
    Attributes, EvaluationBudget, EvaluationError, EvaluationOutcome, Policy,
};
use crate::abac_policy_lifecycle::{PolicyLifecycleError, PolicyVersionCatalog};
use std::collections::BTreeSet;
use std::fmt;

pub const POLICY_VALIDATE_PERMISSION: &str = "abac.policy.validate";
pub const POLICY_WRITE_PERMISSION: &str = "abac.policy.write";
pub const POLICY_PUBLISH_PERMISSION: &str = "abac.policy.publish";
pub const POLICY_ROLLBACK_PERMISSION: &str = "abac.policy.rollback";
pub const POLICY_SIMULATE_PERMISSION: &str = "abac.policy.simulate";
pub const POLICY_EVALUATE_PERMISSION: &str = "abac.policy.evaluate";

/// Permissions already verified by the caller's authentication boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyManagementActor {
    permissions: BTreeSet<String>,
}

impl PolicyManagementActor {
    pub fn from_permissions(permissions: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            permissions: permissions.into_iter().map(Into::into).collect(),
        }
    }

    pub fn allows(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }
}

/// Typed policy-management requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyManagementRequest {
    Validate {
        policy: Policy,
    },
    CreateDraft {
        policy: Policy,
    },
    Publish {
        version: u64,
    },
    Rollback {
        version: u64,
    },
    Simulate {
        version: u64,
        attributes: Attributes,
        budget: EvaluationBudget,
    },
    EvaluatePublished {
        attributes: Attributes,
        budget: EvaluationBudget,
    },
}

/// Typed policy-management responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyManagementResponse {
    Validated {
        policy_id: String,
    },
    DraftCreated {
        version: u64,
    },
    Published {
        version: u64,
    },
    RolledBack {
        version: u64,
    },
    Simulated {
        version: u64,
        outcome: EvaluationOutcome,
    },
    EvaluatedPublished {
        version: u64,
        outcome: EvaluationOutcome,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyManagementError {
    PermissionDenied { permission: &'static str },
    InvalidPolicy { detail: String },
    Lifecycle(PolicyLifecycleError),
}

impl fmt::Display for PolicyManagementError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied { permission } => {
                write!(formatter, "policy_permission_required:{permission}")
            }
            Self::InvalidPolicy { detail } => write!(formatter, "invalid_policy:{detail}"),
            Self::Lifecycle(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyManagementError {}

impl From<PolicyLifecycleError> for PolicyManagementError {
    fn from(error: PolicyLifecycleError) -> Self {
        Self::Lifecycle(error)
    }
}

/// In-memory policy-management service used by HTTP adapters and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyManagementService {
    catalog: PolicyVersionCatalog,
}

impl PolicyManagementService {
    pub fn new(policy_id: impl Into<String>) -> Result<Self, PolicyManagementError> {
        Ok(Self {
            catalog: PolicyVersionCatalog::new(policy_id)?,
        })
    }

    pub fn policy_id(&self) -> &str {
        self.catalog.policy_id()
    }

    pub fn published_version(&self) -> Option<u64> {
        self.catalog.published_version()
    }

    pub fn handle(
        &mut self,
        actor: &PolicyManagementActor,
        request: PolicyManagementRequest,
    ) -> Result<PolicyManagementResponse, PolicyManagementError> {
        match request {
            PolicyManagementRequest::Validate { policy } => {
                require_permission(actor, POLICY_VALIDATE_PERMISSION)?;
                validate_policy(&policy)?;
                Ok(PolicyManagementResponse::Validated {
                    policy_id: policy.id,
                })
            }
            PolicyManagementRequest::CreateDraft { policy } => {
                require_permission(actor, POLICY_WRITE_PERMISSION)?;
                validate_policy(&policy)?;
                let version = self.catalog.create_draft(policy)?;
                Ok(PolicyManagementResponse::DraftCreated { version })
            }
            PolicyManagementRequest::Publish { version } => {
                require_permission(actor, POLICY_PUBLISH_PERMISSION)?;
                self.catalog.publish(version)?;
                Ok(PolicyManagementResponse::Published { version })
            }
            PolicyManagementRequest::Rollback { version } => {
                require_permission(actor, POLICY_ROLLBACK_PERMISSION)?;
                self.catalog.rollback(version)?;
                Ok(PolicyManagementResponse::RolledBack { version })
            }
            PolicyManagementRequest::Simulate {
                version,
                attributes,
                budget,
            } => {
                require_permission(actor, POLICY_SIMULATE_PERMISSION)?;
                let outcome = self.catalog.simulate(version, &attributes, budget)?;
                Ok(PolicyManagementResponse::Simulated { version, outcome })
            }
            PolicyManagementRequest::EvaluatePublished { attributes, budget } => {
                require_permission(actor, POLICY_EVALUATE_PERMISSION)?;
                let version = self
                    .catalog
                    .published_version()
                    .ok_or(PolicyLifecycleError::NoPublishedVersion)?;
                let outcome = self.catalog.evaluate_published(&attributes, budget)?;
                Ok(PolicyManagementResponse::EvaluatedPublished { version, outcome })
            }
        }
    }
}

fn require_permission(
    actor: &PolicyManagementActor,
    permission: &'static str,
) -> Result<(), PolicyManagementError> {
    if actor.allows(permission) {
        Ok(())
    } else {
        Err(PolicyManagementError::PermissionDenied { permission })
    }
}

fn validate_policy(policy: &Policy) -> Result<(), PolicyManagementError> {
    policy.validate().map_err(
        |error: EvaluationError| PolicyManagementError::InvalidPolicy {
            detail: error.to_string(),
        },
    )
}
