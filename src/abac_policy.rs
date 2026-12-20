//! A small, fail-closed ABAC policy evaluator.
//!
//! The evaluator is deliberately independent from HTTP, PostgreSQL, and the
//! RBAC store. Callers provide already verified attributes and receive a
//! decision together with a deterministic explanation. A policy has explicit
//! deny rules and allow rules. Deny rules run first, and a missing attribute,
//! type mismatch, or exhausted evaluation budget denies the request.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A controlled value that may be supplied to an ABAC policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum AttributeValue {
    String(String),
    Bool(bool),
    Integer(i64),
    Set(BTreeSet<String>),
}

impl AttributeValue {
    /// Build a string set with deterministic ordering and duplicate removal.
    pub fn string_set(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::Set(values.into_iter().map(Into::into).collect())
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::Bool(_) => "bool",
            Self::Integer(_) => "integer",
            Self::Set(_) => "set",
        }
    }
}

/// Attributes supplied by the trusted request boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Attributes(BTreeMap<String, AttributeValue>);

impl Attributes {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, value: AttributeValue) {
        self.0.insert(name.into(), value);
    }

    pub fn with(mut self, name: impl Into<String>, value: AttributeValue) -> Self {
        self.insert(name, value);
        self
    }

    pub fn get(&self, name: &str) -> Option<&AttributeValue> {
        self.0.get(name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
}

/// A policy expression. Attribute names are resolved only against the
/// `Attributes` value passed to `Policy::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expr {
    Always,
    Never,
    HasAttribute {
        attribute: String,
    },
    Eq {
        attribute: String,
        value: AttributeValue,
    },
    NotEq {
        attribute: String,
        value: AttributeValue,
    },
    StringIn {
        attribute: String,
        values: BTreeSet<String>,
    },
    SetContains {
        attribute: String,
        value: String,
    },
    SetIntersects {
        attribute: String,
        values: BTreeSet<String>,
    },
    IntegerLt {
        attribute: String,
        value: i64,
    },
    IntegerLte {
        attribute: String,
        value: i64,
    },
    IntegerGt {
        attribute: String,
        value: i64,
    },
    IntegerGte {
        attribute: String,
        value: i64,
    },
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
}

impl Expr {
    pub fn string_in(
        attribute: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::StringIn {
            attribute: attribute.into(),
            values: values.into_iter().map(Into::into).collect(),
        }
    }

    pub fn set_intersects(
        attribute: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::SetIntersects {
            attribute: attribute.into(),
            values: values.into_iter().map(Into::into).collect(),
        }
    }
}

/// Evaluation limits. The caller chooses the limits for the request class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationBudget {
    pub max_steps: usize,
    pub max_depth: usize,
}

impl EvaluationBudget {
    pub fn new(max_steps: usize, max_depth: usize) -> Result<Self, EvaluationError> {
        if max_steps == 0 || max_depth == 0 {
            return Err(EvaluationError::InvalidBudget {
                max_steps,
                max_depth,
            });
        }
        Ok(Self {
            max_steps,
            max_depth,
        })
    }
}

impl Default for EvaluationBudget {
    fn default() -> Self {
        Self {
            max_steps: 256,
            max_depth: 32,
        }
    }
}

/// Errors are part of the audit result. Every error fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum EvaluationError {
    MissingAttribute {
        attribute: String,
    },
    TypeMismatch {
        attribute: String,
        expected: &'static str,
        actual: &'static str,
    },
    InvalidBudget {
        max_steps: usize,
        max_depth: usize,
    },
    StepBudgetExceeded {
        limit: usize,
    },
    DepthBudgetExceeded {
        limit: usize,
    },
    InvalidPolicy {
        detail: String,
    },
}

impl fmt::Display for EvaluationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingAttribute { attribute } => {
                write!(formatter, "missing attribute: {attribute}")
            }
            Self::TypeMismatch {
                attribute,
                expected,
                actual,
            } => write!(
                formatter,
                "attribute {attribute} has type {actual}, expected {expected}"
            ),
            Self::InvalidBudget {
                max_steps,
                max_depth,
            } => write!(
                formatter,
                "evaluation budget must be positive: steps={max_steps}, depth={max_depth}"
            ),
            Self::StepBudgetExceeded { limit } => {
                write!(formatter, "evaluation step budget exceeded: {limit}")
            }
            Self::DepthBudgetExceeded { limit } => {
                write!(formatter, "evaluation depth budget exceeded: {limit}")
            }
            Self::InvalidPolicy { detail } => write!(formatter, "invalid policy: {detail}"),
        }
    }
}

impl std::error::Error for EvaluationError {}

/// The result recorded for one expression in the explanation tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ExplainResult {
    Matched,
    NotMatched,
    Error(EvaluationError),
}

/// Deterministic, auditable evaluation trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExplainNode {
    pub expression: String,
    pub result: ExplainResult,
    pub children: Vec<ExplainNode>,
}

/// Final policy result. `Deny` is the only result used for an error or when no
/// allow rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum DecisionReason {
    AllowRuleMatched,
    DenyRuleMatched,
    DefaultDeny,
    EvaluationError(EvaluationError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluationOutcome {
    pub decision: Decision,
    pub reason: DecisionReason,
    pub steps_used: usize,
    pub explain: ExplainNode,
}

/// A policy with deny rules and allow rules. Deny rules always have priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub deny: Vec<Expr>,
    pub allow: Vec<Expr>,
}

impl Policy {
    pub fn new(
        id: impl Into<String>,
        deny: Vec<Expr>,
        allow: Vec<Expr>,
    ) -> Result<Self, EvaluationError> {
        let policy = Self {
            id: id.into(),
            deny,
            allow,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), EvaluationError> {
        if self.id.trim().is_empty() {
            return Err(EvaluationError::InvalidPolicy {
                detail: "policy id must not be empty".to_owned(),
            });
        }
        for expression in self.deny.iter().chain(&self.allow) {
            validate_expression(expression)?;
        }
        Ok(())
    }
}

fn validate_expression(expression: &Expr) -> Result<(), EvaluationError> {
    match expression {
        Expr::HasAttribute { attribute }
        | Expr::StringIn { attribute, .. }
        | Expr::SetContains { attribute, .. }
        | Expr::SetIntersects { attribute, .. }
        | Expr::IntegerLt { attribute, .. }
        | Expr::IntegerLte { attribute, .. }
        | Expr::IntegerGt { attribute, .. }
        | Expr::IntegerGte { attribute, .. }
        | Expr::Eq { attribute, .. }
        | Expr::NotEq { attribute, .. } => validate_attribute(attribute),
        Expr::And(expressions) | Expr::Or(expressions) => {
            for child in expressions {
                validate_expression(child)?;
            }
            Ok(())
        }
        Expr::Not(child) => validate_expression(child),
        Expr::Always | Expr::Never => Ok(()),
    }
}

fn validate_attribute(attribute: &str) -> Result<(), EvaluationError> {
    if attribute.trim().is_empty() {
        return Err(EvaluationError::InvalidPolicy {
            detail: "attribute name must not be empty".to_owned(),
        });
    }
    Ok(())
}
