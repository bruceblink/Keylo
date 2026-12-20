//! Read-only Keystone to Keylo mapping-plan acceptance.
//!
//! These tests validate the frozen schema evidence and deterministic plan only.
//! They never open PostgreSQL and never write migration or source data.

use keylo::keystone_mapping::{dry_run_json, load_manifest, validate_required_field, MappingError};
use std::collections::BTreeSet;

#[test]
fn mapping_plan_matches_frozen_catalog_and_covers_all_tables() {
    let manifest = load_manifest().expect("mapping manifest must validate");

    assert_eq!(manifest.source.frozen_commit.len(), 40);
    assert_eq!(manifest.source.frozen_tree.len(), 40);
    assert_eq!(manifest.source.public_table_count, 39);
    assert_eq!(manifest.tables.len(), 39);
    assert!(!manifest.mode.write_enabled);
    assert!(!manifest.mode.database_required);
    assert!(!manifest.mode.sensitive_values_included);

    let table_names: BTreeSet<&str> = manifest
        .tables
        .iter()
        .map(|table| table.source_table.as_str())
        .collect();
    assert_eq!(table_names.len(), 39);
    assert_eq!(
        table_names,
        manifest
            .source
            .catalog_public_tables
            .iter()
            .map(String::as_str)
            .collect()
    );
}

#[test]
fn mapping_plan_uses_all_dispositions_and_explicit_domain_gaps() {
    let manifest = load_manifest().expect("mapping manifest must validate");
    let observed: BTreeSet<&str> = manifest
        .tables
        .iter()
        .map(|table| table.disposition.as_str())
        .collect();
    assert_eq!(
        observed,
        ["archive", "derive", "manual-review", "migrate", "reject"]
            .into_iter()
            .collect()
    );
    let files = manifest
        .domain_coverage
        .iter()
        .find(|domain| domain.domain == "files")
        .expect("file coverage must be explicit");
    assert!(files.source_tables.is_empty());
    assert_eq!(files.status, "manual-review");
    assert!(manifest
        .tables
        .iter()
        .flat_map(|table| table.fields.iter())
        .all(|field| !field.reason.is_empty()));
}

#[test]
fn dry_run_output_is_stable_and_has_no_write_or_value_mode() {
    let first = dry_run_json().expect("first dry-run must pass");
    let second = dry_run_json().expect("second dry-run must pass");
    assert_eq!(first, second);
    assert!(first.contains("\"write_enabled\":false"));
    assert!(first.contains("\"sensitive_values_included\":false"));
    assert!(!first.contains("password_hash_value"));
    assert!(!first.contains("secret_value"));
    assert!(!first.contains("token_value"));
}

#[test]
fn unknown_tables_and_required_fields_fail_closed() {
    assert!(matches!(
        validate_required_field("unknown_table", "id"),
        Err(MappingError::UnknownTable(table)) if table == "unknown_table"
    ));
    assert!(matches!(
        validate_required_field("sys_user", "unknown_field"),
        Err(MappingError::UnknownField { table, field })
            if table == "sys_user" && field == "unknown_field"
    ));
    validate_required_field("sys_user", "username").expect("known required field must pass");
    validate_required_field("sys_api_key", "key_hash")
        .expect("credential field must be explicitly classified");
}
