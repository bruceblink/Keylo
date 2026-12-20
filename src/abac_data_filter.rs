//! K5 data scope filtering adapters.
//!
//! This module evaluates an already validated ABAC policy against trusted row
//! attributes. It does not build SQL or fetch rows.

use crate::abac_policy::{Attributes, Decision, EvaluationBudget, EvaluationOutcome, Policy};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRow {
    pub id: String,
    pub attributes: Attributes,
}

impl DataRow {
    pub fn new(id: impl Into<String>, attributes: Attributes) -> Result<Self, FilterError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(FilterError::EmptyRowId);
        }
        Ok(Self { id, attributes })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterLimits {
    pub max_rows: usize,
    pub evaluation: EvaluationBudget,
}

impl FilterLimits {
    pub fn new(max_rows: usize, evaluation: EvaluationBudget) -> Result<Self, FilterError> {
        if max_rows == 0 {
            return Err(FilterError::InvalidRowLimit { max_rows });
        }
        Ok(Self {
            max_rows,
            evaluation,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    EmptyRowId,
    DuplicateRowId(String),
    InvalidRowLimit { max_rows: usize },
    RowLimitExceeded { limit: usize, actual: usize },
}

impl fmt::Display for FilterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRowId => formatter.write_str("data_filter_empty_row_id"),
            Self::DuplicateRowId(id) => write!(formatter, "data_filter_duplicate_row_id:{id}"),
            Self::InvalidRowLimit { max_rows } => {
                write!(formatter, "data_filter_invalid_row_limit:{max_rows}")
            }
            Self::RowLimitExceeded { limit, actual } => {
                write!(formatter, "data_filter_row_limit_exceeded:{limit}:{actual}")
            }
        }
    }
}

impl std::error::Error for FilterError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowFilterDecision {
    pub id: String,
    pub outcome: EvaluationOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredRows {
    pub included_ids: Vec<String>,
    pub decisions: Vec<RowFilterDecision>,
}

impl FilteredRows {
    pub fn page(&self, offset: usize, limit: usize) -> FilterPage {
        let total = self.included_ids.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        FilterPage {
            offset,
            limit,
            total,
            ids: self.included_ids[start..end].to_vec(),
            next_offset: (end < total).then_some(end),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterPage {
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub ids: Vec<String>,
    pub next_offset: Option<usize>,
}

pub fn filter_rows(
    policy: &Policy,
    rows: &[DataRow],
    limits: FilterLimits,
) -> Result<FilteredRows, FilterError> {
    if rows.len() > limits.max_rows {
        return Err(FilterError::RowLimitExceeded {
            limit: limits.max_rows,
            actual: rows.len(),
        });
    }
    let mut ids = BTreeSet::new();
    for row in rows {
        if !ids.insert(row.id.clone()) {
            return Err(FilterError::DuplicateRowId(row.id.clone()));
        }
    }
    let mut decisions = rows
        .iter()
        .map(|row| RowFilterDecision {
            id: row.id.clone(),
            outcome: policy.evaluate(&row.attributes, limits.evaluation),
        })
        .collect::<Vec<_>>();
    decisions.sort_by(|left, right| left.id.cmp(&right.id));
    let included_ids = decisions
        .iter()
        .filter(|decision| decision.outcome.decision == Decision::Allow)
        .map(|decision| decision.id.clone())
        .collect();
    Ok(FilteredRows {
        included_ids,
        decisions,
    })
}
