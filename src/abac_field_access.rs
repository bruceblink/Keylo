//! K5 field-level access and redaction adapters.
//!
//! The catalog consumes trusted attributes and policy definitions. It does not
//! extract values from HTTP or databases. A caller supplies the value only for
//! a read request, and the adapter never includes that value in a denied or
//! redacted result.

use crate::abac_policy::{
    Attributes, Decision, DecisionReason, EvaluationBudget, EvaluationOutcome, Policy,
};
use std::collections::BTreeMap;
use std::fmt;

pub const REDACTED_VALUE: &str = "[REDACTED]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldAction {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRule {
    pub name: String,
    pub sensitive: bool,
    pub read_policy: Policy,
    pub write_policy: Policy,
    pub reveal_policy: Option<Policy>,
}

impl FieldRule {
    pub fn new(
        name: impl Into<String>,
        sensitive: bool,
        read_policy: Policy,
        write_policy: Policy,
        reveal_policy: Option<Policy>,
    ) -> Result<Self, FieldAccessError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(FieldAccessError::EmptyFieldName);
        }
        if read_policy.validate().is_err() || write_policy.validate().is_err() {
            return Err(FieldAccessError::InvalidPolicy);
        }
        if reveal_policy
            .as_ref()
            .is_some_and(|policy| policy.validate().is_err())
        {
            return Err(FieldAccessError::InvalidPolicy);
        }
        Ok(Self {
            name,
            sensitive,
            read_policy,
            write_policy,
            reveal_policy,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldCatalog {
    rules: BTreeMap<String, FieldRule>,
}

impl FieldCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, rule: FieldRule) -> Result<(), FieldAccessError> {
        if self.rules.insert(rule.name.clone(), rule).is_some() {
            return Err(FieldAccessError::DuplicateField);
        }
        Ok(())
    }

    pub fn get(&self, field: &str) -> Option<&FieldRule> {
        self.rules.get(field)
    }

    pub fn evaluate(
        &self,
        request: FieldAccessRequest<'_>,
    ) -> Result<FieldAccessDecision, FieldAccessError> {
        let rule = self
            .rules
            .get(request.field)
            .ok_or_else(|| FieldAccessError::UnknownField(request.field.to_owned()))?;
        let policy = match request.action {
            FieldAction::Read => &rule.read_policy,
            FieldAction::Write => &rule.write_policy,
        };
        let policy_outcome = policy.evaluate(request.attributes, request.budget);
        if policy_outcome.decision != Decision::Allow {
            return Ok(FieldAccessDecision::denied(
                rule,
                request.action,
                policy_outcome,
                None,
            ));
        }

        if request.action == FieldAction::Read && rule.sensitive {
            return Ok(self.evaluate_sensitive_read(rule, request, policy_outcome));
        }

        Ok(FieldAccessDecision {
            field: rule.name.clone(),
            action: request.action,
            allowed: true,
            redacted: false,
            value: request.value.map(str::to_owned),
            policy_outcome,
            reveal_outcome: None,
        })
    }

    fn evaluate_sensitive_read(
        &self,
        rule: &FieldRule,
        request: FieldAccessRequest<'_>,
        policy_outcome: EvaluationOutcome,
    ) -> FieldAccessDecision {
        let Some(reveal_policy) = rule.reveal_policy.as_ref() else {
            return FieldAccessDecision {
                field: rule.name.clone(),
                action: request.action,
                allowed: true,
                redacted: true,
                value: Some(REDACTED_VALUE.to_owned()),
                policy_outcome,
                reveal_outcome: None,
            };
        };
        let reveal_outcome = reveal_policy.evaluate(request.attributes, request.budget);
        if reveal_outcome.decision == Decision::Allow {
            FieldAccessDecision {
                field: rule.name.clone(),
                action: request.action,
                allowed: true,
                redacted: false,
                value: request.value.map(str::to_owned),
                policy_outcome,
                reveal_outcome: Some(reveal_outcome),
            }
        } else {
            FieldAccessDecision {
                field: rule.name.clone(),
                action: request.action,
                allowed: true,
                redacted: true,
                value: Some(REDACTED_VALUE.to_owned()),
                policy_outcome,
                reveal_outcome: Some(reveal_outcome),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldAccessRequest<'a> {
    pub field: &'a str,
    pub action: FieldAction,
    pub value: Option<&'a str>,
    pub attributes: &'a Attributes,
    pub budget: EvaluationBudget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldAccessDecision {
    pub field: String,
    pub action: FieldAction,
    pub allowed: bool,
    pub redacted: bool,
    pub value: Option<String>,
    pub policy_outcome: EvaluationOutcome,
    pub reveal_outcome: Option<EvaluationOutcome>,
}

impl FieldAccessDecision {
    fn denied(
        rule: &FieldRule,
        action: FieldAction,
        policy_outcome: EvaluationOutcome,
        reveal_outcome: Option<EvaluationOutcome>,
    ) -> Self {
        Self {
            field: rule.name.clone(),
            action,
            allowed: false,
            redacted: false,
            value: None,
            policy_outcome,
            reveal_outcome,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldAccessError {
    EmptyFieldName,
    DuplicateField,
    UnknownField(String),
    InvalidPolicy,
}

impl fmt::Display for FieldAccessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFieldName => formatter.write_str("field_access_empty_field_name"),
            Self::DuplicateField => formatter.write_str("field_access_duplicate_field"),
            Self::UnknownField(field) => write!(formatter, "field_access_unknown_field:{field}"),
            Self::InvalidPolicy => formatter.write_str("field_access_invalid_policy"),
        }
    }
}

impl std::error::Error for FieldAccessError {}

pub fn denial_reason(decision: &FieldAccessDecision) -> Option<&DecisionReason> {
    if decision.allowed {
        None
    } else {
        Some(&decision.policy_outcome.reason)
    }
}
