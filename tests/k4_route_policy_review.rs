//! K4 route policy review evidence checks.
//!
//! The review fixture mirrors source declarations with explicit placeholders.
//! It does not grant access or replace runtime authorization checks.

use serde::Deserialize;
use std::collections::BTreeSet;

const INVENTORY_JSON: &str = include_str!("../docs/design/fixtures/K4_ROUTE_SOURCE_INVENTORY.json");
const POLICY_REVIEW_JSON: &str =
    include_str!("../docs/design/fixtures/K4_ROUTE_POLICY_REVIEW.json");

#[derive(Debug, Deserialize)]
struct RouteSourceInventory {
    entries: Vec<RouteSourceEntry>,
}

#[derive(Debug, Deserialize)]
struct RouteSourceEntry {
    source_path: String,
    line_number: usize,
}

#[derive(Debug, Deserialize)]
struct RoutePolicyReview {
    schema_version: u32,
    status: String,
    entry_count: usize,
    entries: Vec<RoutePolicyEntry>,
}

#[derive(Debug, Deserialize)]
struct RoutePolicyEntry {
    operation_id: String,
    method: String,
    path_template: String,
    access_type: String,
    organization_scope: String,
    application_scope: String,
    required_permissions: Vec<String>,
    status: String,
    source_path: String,
    line: usize,
}

fn inventory() -> RouteSourceInventory {
    serde_json::from_str(INVENTORY_JSON).expect("source inventory must be valid JSON")
}

fn policy_review() -> RoutePolicyReview {
    serde_json::from_str(POLICY_REVIEW_JSON).expect("policy review must be valid JSON")
}

#[test]
fn route_policy_review_has_expected_metadata_and_count() {
    let policy = policy_review();

    assert_eq!(policy.schema_version, 1);
    assert_eq!(policy.status, "review_required");
    assert_eq!(policy.entry_count, 309);
    assert_eq!(policy.entries.len(), policy.entry_count);
}

#[test]
fn route_policy_review_covers_every_source_identity_once() {
    let inventory = inventory();
    let policy = policy_review();
    assert_eq!(inventory.entries.len(), 309);

    let expected = inventory
        .entries
        .iter()
        .map(|entry| (entry.source_path.clone(), entry.line_number))
        .collect::<BTreeSet<_>>();
    let actual = policy
        .entries
        .iter()
        .map(|entry| (entry.source_path.clone(), entry.line))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        actual, expected,
        "policy review source identity coverage is stale"
    );

    let operation_ids = policy
        .entries
        .iter()
        .map(|entry| entry.operation_id.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(operation_ids.len(), policy.entries.len());
}

#[test]
fn route_policy_review_entries_are_explicit_review_placeholders() {
    let policy = policy_review();

    for entry in &policy.entries {
        assert!(!entry.operation_id.trim().is_empty());
        assert!(!entry.method.trim().is_empty());
        assert!(!entry.path_template.trim().is_empty());
        assert!(!entry.access_type.trim().is_empty());
        assert!(!entry.organization_scope.trim().is_empty());
        assert!(!entry.application_scope.trim().is_empty());
        assert!(!entry.source_path.trim().is_empty());
        assert!(entry.line > 0);

        let expected_method = match (entry.source_path.as_str(), entry.line) {
            ("src/routes/setup.rs", 9)
            | ("src/routes/machine_workload.rs", 55 | 59)
            | ("src/routes/private_ca_renewal_operations.rs", 15)
            | ("src/routes/private_ca.rs", 14 | 26 | 30 | 34 | 42 | 46 | 54 | 62 | 70 | 78 | 82) => {
                "POST"
            }
            ("src/routes/private_acme.rs", 21 | 22 | 28 | 29 | 33 | 37 | 41 | 45 | 52) => "POST",
            ("src/routes/private_acme_admin.rs", 11) => "POST",
            ("src/routes/private_acme_admin.rs", 15) => "GET",
            ("src/routes/private_ca.rs", 18 | 22 | 38 | 50 | 58 | 66 | 74) => "GET",
            _ => "GET",
        };
        assert_eq!(entry.method, expected_method);
        assert_eq!(
            entry.path_template,
            format!("/review-required/{}", entry.line)
        );
        assert_eq!(entry.access_type, "authenticated");
        assert_eq!(entry.organization_scope, "none");
        assert_eq!(entry.application_scope, "unknown");
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.status, "review_required");
    }
}
