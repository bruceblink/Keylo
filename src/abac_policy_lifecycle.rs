//! K5 policy version lifecycle and deterministic simulation.
//!
//! This module keeps policy version transitions in memory. Persistence and
//! authorization for lifecycle operations remain outside this pure component.
//! Invalid transitions fail closed and simulation never changes lifecycle
//! state.

use crate::abac_policy::{Attributes, EvaluationBudget, EvaluationOutcome, Policy};
use std::collections::BTreeMap;
use std::fmt;

/// Lifecycle state for one immutable policy version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyVersionState {
    /// A version that can be published.
    Draft,
    /// The version selected for live evaluation.
    Published,
    /// A previously published version that can be restored by rollback.
    RolledBack,
}

/// A policy and its immutable version number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyVersion {
    pub version: u64,
    pub policy: Policy,
    pub state: PolicyVersionState,
}

/// Stable lifecycle failures. Every failure leaves the catalog unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyLifecycleError {
    InvalidPolicyId,
    VersionOverflow,
    UnknownVersion(u64),
    InvalidTransition {
        version: u64,
        state: PolicyVersionState,
        operation: &'static str,
    },
    NoPublishedVersion,
}

impl fmt::Display for PolicyLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicyId => formatter.write_str("policy_id_must_not_be_empty"),
            Self::VersionOverflow => formatter.write_str("policy_version_overflow"),
            Self::UnknownVersion(version) => write!(formatter, "unknown_policy_version:{version}"),
            Self::InvalidTransition {
                version,
                state,
                operation,
            } => {
                write!(
                    formatter,
                    "invalid_policy_transition:{operation}:{version}:{state:?}"
                )
            }
            Self::NoPublishedVersion => formatter.write_str("no_published_policy_version"),
        }
    }
}

impl std::error::Error for PolicyLifecycleError {}

/// In-memory version catalog used by lifecycle tests and future persistence
/// adapters. At most one version is published at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyVersionCatalog {
    policy_id: String,
    next_version: u64,
    versions: BTreeMap<u64, PolicyVersion>,
}

impl PolicyVersionCatalog {
    /// Create an empty catalog for one stable policy identifier.
    pub fn new(policy_id: impl Into<String>) -> Result<Self, PolicyLifecycleError> {
        let policy_id = policy_id.into();
        if policy_id.trim().is_empty() {
            return Err(PolicyLifecycleError::InvalidPolicyId);
        }
        Ok(Self {
            policy_id,
            next_version: 1,
            versions: BTreeMap::new(),
        })
    }

    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Store a validated draft and return its immutable version number.
    pub fn create_draft(&mut self, policy: Policy) -> Result<u64, PolicyLifecycleError> {
        if policy.id != self.policy_id {
            return Err(PolicyLifecycleError::InvalidPolicyId);
        }
        policy
            .validate()
            .map_err(|_| PolicyLifecycleError::InvalidPolicyId)?;
        let version = self.next_version;
        self.next_version = self
            .next_version
            .checked_add(1)
            .ok_or(PolicyLifecycleError::VersionOverflow)?;
        self.versions.insert(
            version,
            PolicyVersion {
                version,
                policy,
                state: PolicyVersionState::Draft,
            },
        );
        Ok(version)
    }

    /// Publish a draft and retire the current published version.
    pub fn publish(&mut self, version: u64) -> Result<(), PolicyLifecycleError> {
        let state = self.state(version)?;
        if state != PolicyVersionState::Draft {
            return Err(PolicyLifecycleError::InvalidTransition {
                version,
                state,
                operation: "publish",
            });
        }
        for item in self.versions.values_mut() {
            if item.state == PolicyVersionState::Published {
                item.state = PolicyVersionState::RolledBack;
            }
        }
        self.versions
            .get_mut(&version)
            .expect("validated version must exist")
            .state = PolicyVersionState::Published;
        Ok(())
    }

    /// Restore a previously published version.
    pub fn rollback(&mut self, version: u64) -> Result<(), PolicyLifecycleError> {
        let state = self.state(version)?;
        if state != PolicyVersionState::RolledBack {
            return Err(PolicyLifecycleError::InvalidTransition {
                version,
                state,
                operation: "rollback",
            });
        }
        if self.published_version().is_none() {
            return Err(PolicyLifecycleError::NoPublishedVersion);
        }
        for item in self.versions.values_mut() {
            if item.state == PolicyVersionState::Published {
                item.state = PolicyVersionState::RolledBack;
            }
        }
        self.versions
            .get_mut(&version)
            .expect("validated version must exist")
            .state = PolicyVersionState::Published;
        Ok(())
    }

    pub fn get(&self, version: u64) -> Result<&PolicyVersion, PolicyLifecycleError> {
        self.versions
            .get(&version)
            .ok_or(PolicyLifecycleError::UnknownVersion(version))
    }

    pub fn published_version(&self) -> Option<u64> {
        self.versions
            .values()
            .find(|item| item.state == PolicyVersionState::Published)
            .map(|item| item.version)
    }

    /// Simulate one version without changing the catalog state.
    pub fn simulate(
        &self,
        version: u64,
        attributes: &Attributes,
        budget: EvaluationBudget,
    ) -> Result<EvaluationOutcome, PolicyLifecycleError> {
        Ok(self.get(version)?.policy.evaluate(attributes, budget))
    }

    /// Evaluate the currently published version.
    pub fn evaluate_published(
        &self,
        attributes: &Attributes,
        budget: EvaluationBudget,
    ) -> Result<EvaluationOutcome, PolicyLifecycleError> {
        let version = self
            .published_version()
            .ok_or(PolicyLifecycleError::NoPublishedVersion)?;
        self.simulate(version, attributes, budget)
    }

    fn state(&self, version: u64) -> Result<PolicyVersionState, PolicyLifecycleError> {
        Ok(self.get(version)?.state)
    }
}
