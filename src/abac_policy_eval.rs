//! Evaluation implementation for the public K5 policy types.

use crate::abac_policy::{
    AttributeValue, Attributes, Decision, DecisionReason, EvaluationBudget, EvaluationError,
    EvaluationOutcome, ExplainNode, ExplainResult, Expr, Policy,
};
use std::collections::BTreeSet;

impl Policy {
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
        if let Err(error) = self.consume(depth) {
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
