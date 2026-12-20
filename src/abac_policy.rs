//! A small, fail-closed ABAC policy evaluator.
//!
//! The evaluator is deliberately independent from HTTP, PostgreSQL, and the
//! RBAC store. Callers provide already verified attributes and receive a
//! decision together with a deterministic explanation. A policy has explicit
//! deny rules and allow rules. Deny rules run first, and a missing attribute,
//! type mismatch, or exhausted evaluation budget denies the request.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A controlled value that may be supplied to an ABAC policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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

    fn kind(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::Bool(_) => "bool",
            Self::Integer(_) => "integer",
            Self::Set(_) => "set",
        }
    }
}

/// Attributes supplied by the trusted request boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainResult {
    Matched,
    NotMatched,
    Error(EvaluationError),
}

/// Deterministic, auditable evaluation trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainNode {
    pub expression: String,
    pub result: ExplainResult,
    pub children: Vec<ExplainNode>,
}

/// Final policy result. `Deny` is the only result used for an error or when no
/// allow rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionReason {
    AllowRuleMatched,
    DenyRuleMatched,
    DefaultDeny,
    EvaluationError(EvaluationError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationOutcome {
    pub decision: Decision,
    pub reason: DecisionReason,
    pub steps_used: usize,
    pub explain: ExplainNode,
}

/// A policy with deny rules and allow rules. Deny rules always have priority.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    pub fn evaluate(&self, attributes: &Attributes, budget: EvaluationBudget) -> EvaluationOutcome {
        let mut state = EvalState {
            attributes,
            budget,
            steps: 0,
        };
        let mut traces = Vec::new();

        for expression in &self.deny {
            let node = state.evaluate(expression, 1);
            let result = node.result.clone();
            traces.push(node);
            match result {
                ExplainResult::Matched => {
                    return state.outcome(Decision::Deny, DecisionReason::DenyRuleMatched, traces)
                }
                ExplainResult::NotMatched => {}
                ExplainResult::Error(error) => {
                    return state.outcome(
                        Decision::Deny,
                        DecisionReason::EvaluationError(error),
                        traces,
                    )
                }
            }
        }

        for expression in &self.allow {
            let node = state.evaluate(expression, 1);
            let result = node.result.clone();
            traces.push(node);
            match result {
                ExplainResult::Matched => {
                    return state.outcome(Decision::Allow, DecisionReason::AllowRuleMatched, traces)
                }
                ExplainResult::NotMatched => {}
                ExplainResult::Error(error) => {
                    return state.outcome(
                        Decision::Deny,
                        DecisionReason::EvaluationError(error),
                        traces,
                    )
                }
            }
        }

        state.outcome(Decision::Deny, DecisionReason::DefaultDeny, traces)
    }
}

struct EvalState<'a> {
    attributes: &'a Attributes,
    budget: EvaluationBudget,
    steps: usize,
}

impl<'a> EvalState<'a> {
    fn outcome(
        &self,
        decision: Decision,
        reason: DecisionReason,
        traces: Vec<ExplainNode>,
    ) -> EvaluationOutcome {
        let result = match &reason {
            DecisionReason::EvaluationError(error) => ExplainResult::Error(error.clone()),
            DecisionReason::AllowRuleMatched | DecisionReason::DenyRuleMatched => {
                ExplainResult::Matched
            }
            DecisionReason::DefaultDeny => ExplainResult::NotMatched,
        };
        EvaluationOutcome {
            decision,
            reason,
            steps_used: self.steps,
            explain: ExplainNode {
                expression: "policy".to_owned(),
                result,
                children: traces,
            },
        }
    }

    fn evaluate(&mut self, expression: &Expr, depth: usize) -> ExplainNode {
        let consumed = self.consume(depth);
        if let Err(error) = consumed {
            return ExplainNode {
                expression: expression_label(expression),
                result: ExplainResult::Error(error),
                children: Vec::new(),
            };
        }

        let mut children = Vec::new();
        let value = match expression {
            Expr::Always => Ok(true),
            Expr::Never => Ok(false),
            Expr::HasAttribute { attribute } => Ok(self.attributes.contains(attribute)),
            Expr::Eq { attribute, value } => {
                self.compare(attribute, value, |left, right| left == right)
            }
            Expr::NotEq { attribute, value } => {
                self.compare(attribute, value, |left, right| left != right)
            }
            Expr::StringIn { attribute, values } => self.string_in(attribute, values),
            Expr::SetContains { attribute, value } => self.set_contains(attribute, value),
            Expr::SetIntersects { attribute, values } => self.set_intersects(attribute, values),
            Expr::IntegerLt { attribute, value } => {
                self.integer_compare(attribute, *value, |left, right| left < right)
            }
            Expr::IntegerLte { attribute, value } => {
                self.integer_compare(attribute, *value, |left, right| left <= right)
            }
            Expr::IntegerGt { attribute, value } => {
                self.integer_compare(attribute, *value, |left, right| left > right)
            }
            Expr::IntegerGte { attribute, value } => {
                self.integer_compare(attribute, *value, |left, right| left >= right)
            }
            Expr::And(expressions) => {
                let mut result = true;
                for child in expressions {
                    let node = self.evaluate(child, depth + 1);
                    let node_result = node.result.clone();
                    match node_result {
                        ExplainResult::Matched => {}
                        ExplainResult::NotMatched => {
                            result = false;
                            children.push(node);
                            break;
                        }
                        ExplainResult::Error(error) => {
                            children.push(node);
                            return self.error_node(expression, children, error);
                        }
                    }
                    children.push(node);
                }
                Ok(result)
            }
            Expr::Or(expressions) => {
                let mut result = false;
                for child in expressions {
                    let node = self.evaluate(child, depth + 1);
                    let node_result = node.result.clone();
                    match node_result {
                        ExplainResult::Matched => {
                            result = true;
                            children.push(node);
                            break;
                        }
                        ExplainResult::NotMatched => {}
                        ExplainResult::Error(error) => {
                            children.push(node);
                            return self.error_node(expression, children, error);
                        }
                    }
                    children.push(node);
                }
                Ok(result)
            }
            Expr::Not(child) => {
                let node = self.evaluate(child, depth + 1);
                let node_result = node.result.clone();
                match node_result {
                    ExplainResult::Matched => {
                        children.push(node);
                        Ok(false)
                    }
                    ExplainResult::NotMatched => {
                        children.push(node);
                        Ok(true)
                    }
                    ExplainResult::Error(error) => {
                        children.push(node);
                        return self.error_node(expression, children, error);
                    }
                }
            }
        };

        match value {
            Ok(true) => ExplainNode {
                expression: expression_label(expression),
                result: ExplainResult::Matched,
                children,
            },
            Ok(false) => ExplainNode {
                expression: expression_label(expression),
                result: ExplainResult::NotMatched,
                children,
            },
            Err(error) => self.error_node(expression, children, error),
        }
    }

    fn error_node(
        &self,
        expression: &Expr,
        children: Vec<ExplainNode>,
        error: EvaluationError,
    ) -> ExplainNode {
        ExplainNode {
            expression: expression_label(expression),
            result: ExplainResult::Error(error),
            children,
        }
    }

    fn consume(&mut self, depth: usize) -> Result<(), EvaluationError> {
        if depth > self.budget.max_depth {
            return Err(EvaluationError::DepthBudgetExceeded {
                limit: self.budget.max_depth,
            });
        }
        self.steps += 1;
        if self.steps > self.budget.max_steps {
            return Err(EvaluationError::StepBudgetExceeded {
                limit: self.budget.max_steps,
            });
        }
        Ok(())
    }

    fn value(&self, attribute: &str) -> Result<&AttributeValue, EvaluationError> {
        self.attributes
            .get(attribute)
            .ok_or_else(|| EvaluationError::MissingAttribute {
                attribute: attribute.to_owned(),
            })
    }

    fn compare<F>(
        &self,
        attribute: &str,
        expected: &AttributeValue,
        operation: F,
    ) -> Result<bool, EvaluationError>
    where
        F: FnOnce(&AttributeValue, &AttributeValue) -> bool,
    {
        let actual = self.value(attribute)?;
        if actual.kind() != expected.kind() {
            return Err(EvaluationError::TypeMismatch {
                attribute: attribute.to_owned(),
                expected: expected.kind(),
                actual: actual.kind(),
            });
        }
        Ok(operation(actual, expected))
    }

    fn string_in(
        &self,
        attribute: &str,
        values: &BTreeSet<String>,
    ) -> Result<bool, EvaluationError> {
        match self.value(attribute)? {
            AttributeValue::String(actual) => Ok(values.contains(actual)),
            actual => Err(EvaluationError::TypeMismatch {
                attribute: attribute.to_owned(),
                expected: "string",
                actual: actual.kind(),
            }),
        }
    }

    fn set_contains(&self, attribute: &str, value: &str) -> Result<bool, EvaluationError> {
        match self.value(attribute)? {
            AttributeValue::Set(actual) => Ok(actual.contains(value)),
            actual => Err(EvaluationError::TypeMismatch {
                attribute: attribute.to_owned(),
                expected: "set",
                actual: actual.kind(),
            }),
        }
    }

    fn set_intersects(
        &self,
        attribute: &str,
        values: &BTreeSet<String>,
    ) -> Result<bool, EvaluationError> {
        match self.value(attribute)? {
            AttributeValue::Set(actual) => Ok(actual.iter().any(|item| values.contains(item))),
            actual => Err(EvaluationError::TypeMismatch {
                attribute: attribute.to_owned(),
                expected: "set",
                actual: actual.kind(),
            }),
        }
    }

    fn integer_compare<F>(
        &self,
        attribute: &str,
        expected: i64,
        operation: F,
    ) -> Result<bool, EvaluationError>
    where
        F: FnOnce(i64, i64) -> bool,
    {
        match self.value(attribute)? {
            AttributeValue::Integer(actual) => Ok(operation(*actual, expected)),
            actual => Err(EvaluationError::TypeMismatch {
                attribute: attribute.to_owned(),
                expected: "integer",
                actual: actual.kind(),
            }),
        }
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

fn expression_label(expression: &Expr) -> String {
    match expression {
        Expr::Always => "always".to_owned(),
        Expr::Never => "never".to_owned(),
        Expr::HasAttribute { attribute } => format!("has({attribute})"),
        Expr::Eq { attribute, value } => format!("eq({attribute}, {})", value.kind()),
        Expr::NotEq { attribute, value } => format!("neq({attribute}, {})", value.kind()),
        Expr::StringIn { attribute, .. } => format!("string_in({attribute})"),
        Expr::SetContains { attribute, .. } => format!("set_contains({attribute})"),
        Expr::SetIntersects { attribute, .. } => format!("set_intersects({attribute})"),
        Expr::IntegerLt { attribute, .. } => format!("integer_lt({attribute})"),
        Expr::IntegerLte { attribute, .. } => format!("integer_lte({attribute})"),
        Expr::IntegerGt { attribute, .. } => format!("integer_gt({attribute})"),
        Expr::IntegerGte { attribute, .. } => format!("integer_gte({attribute})"),
        Expr::And(_) => "and".to_owned(),
        Expr::Or(_) => "or".to_owned(),
        Expr::Not(_) => "not".to_owned(),
    }
}
