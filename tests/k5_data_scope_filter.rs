//! K5 bounded data scope filtering vectors.

use keylo::abac_data_filter::{filter_rows, DataRow, FilterError, FilterLimits};
use keylo::abac_policy::{AttributeValue, EvaluationBudget, Expr, Policy};

fn policy() -> Policy {
    Policy::new(
        "k5.resource.scope",
        vec![Expr::Eq {
            attribute: "resource.suspended".to_owned(),
            value: AttributeValue::Bool(true),
        }],
        vec![Expr::Eq {
            attribute: "resource.tenant_id".to_owned(),
            value: AttributeValue::String("tenant-a".to_owned()),
        }],
    )
    .expect("policy must be valid")
}

fn row(id: &str, tenant: &str, suspended: bool) -> DataRow {
    DataRow::new(
        id,
        keylo::abac_policy::Attributes::new()
            .with(
                "resource.tenant_id",
                AttributeValue::String(tenant.to_owned()),
            )
            .with("resource.suspended", AttributeValue::Bool(suspended)),
    )
    .expect("row must be valid")
}

fn limits(max_rows: usize) -> FilterLimits {
    FilterLimits::new(max_rows, EvaluationBudget::default()).expect("limits must be valid")
}

#[test]
fn filters_rows_with_deny_priority_and_stable_page_metadata() {
    let result = filter_rows(
        &policy(),
        &[
            row("r-2", "tenant-a", false),
            row("r-1", "tenant-a", true),
            row("r-3", "tenant-b", false),
        ],
        limits(10),
    )
    .expect("filter must succeed");
    assert_eq!(result.included_ids, vec!["r-2"]);
    let page = result.page(0, 1);
    assert_eq!(page.ids, vec!["r-2"]);
    assert_eq!(page.total, 1);
    assert_eq!(page.next_offset, None);
    assert_eq!(result.decisions.len(), 3);
}

#[test]
fn rejects_duplicate_ids_and_row_budget_overflow() {
    let duplicate = filter_rows(
        &policy(),
        &[
            row("same", "tenant-a", false),
            row("same", "tenant-a", false),
        ],
        limits(10),
    );
    assert_eq!(
        duplicate,
        Err(FilterError::DuplicateRowId("same".to_owned()))
    );
    let overflow = filter_rows(
        &policy(),
        &[row("r-1", "tenant-a", false), row("r-2", "tenant-a", false)],
        limits(1),
    );
    assert_eq!(
        overflow,
        Err(FilterError::RowLimitExceeded {
            limit: 1,
            actual: 2
        })
    );
}

#[test]
fn fails_closed_on_missing_attributes_or_evaluation_budget() {
    let missing = DataRow::new(
        "missing",
        keylo::abac_policy::Attributes::new()
            .with("resource.suspended", AttributeValue::Bool(false)),
    )
    .expect("row must be valid");
    let result = filter_rows(&policy(), &[missing], limits(10)).expect("filter returns decisions");
    assert!(result.included_ids.is_empty());
    assert!(matches!(
        result.decisions[0].outcome.reason,
        keylo::abac_policy::DecisionReason::EvaluationError(_)
    ));
    let tight_limits =
        FilterLimits::new(10, EvaluationBudget::new(1, 4).expect("budget")).expect("limits");
    let budget = filter_rows(&policy(), &[row("r-1", "tenant-a", false)], tight_limits)
        .expect("filter returns budget decision");
    assert!(budget.included_ids.is_empty());
}
