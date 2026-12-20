//! Synthetic Keystone conversion planning acceptance.
//!
//! The planner receives only synthetic rows and explicit mappings. It never
//! opens PostgreSQL, executes SQL, or returns source values in its report.

use keylo::keystone_conversion::{
    dry_run, dry_run_json, ConversionError, ConversionInput, SourceRow,
};
use serde_json::json;
use std::collections::BTreeMap;

fn row(values: &[(&str, serde_json::Value)]) -> SourceRow {
    values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect()
}

fn input(table: &str, rows: Vec<SourceRow>) -> ConversionInput {
    let mut source_rows = BTreeMap::new();
    source_rows.insert(table.to_owned(), rows);
    ConversionInput {
        rows: source_rows,
        ..ConversionInput::default()
    }
}

fn role_row(role_id: &str, role_key: &str) -> SourceRow {
    row(&[
        ("role_id", json!(role_id)),
        ("role_name", json!("Synthetic administrator")),
        ("role_key", json!(role_key)),
        ("role_sort", json!(1)),
        ("data_scope", json!("all")),
        ("status", json!("active")),
    ])
}

#[test]
fn safe_migrate_requires_tenant_and_unique_target() {
    let source_row = role_row("role-1", "synthetic-admin");
    let row_key = "sys_role:role-1".to_owned();
    let mut conversion = input("sys_role", vec![source_row]);
    conversion
        .tenant_map
        .insert(row_key.clone(), "tenant-a".to_owned());
    let report = dry_run(&conversion).expect("safe role conversion must plan");
    assert_eq!(report.rows[0].row_key, row_key);
    assert_eq!(report.rows[0].action, "planned_migrate");
    assert_eq!(
        report.rows[0].conflict_code.as_deref(),
        Some("safe_migrate")
    );
    assert!(report.rows[0].planned_field_count > 0);

    let mut blocked = conversion;
    blocked
        .target_collisions
        .insert("roles:synthetic-admin".to_owned());
    let report = dry_run(&blocked).expect("collision must be reported, not written");
    assert_eq!(report.rows[0].action, "blocked");
    assert_eq!(
        report.rows[0].conflict_code.as_deref(),
        Some("duplicate_target")
    );
}

#[test]
fn derive_rows_require_explicit_id_references() {
    let source_row = row(&[
        ("role_id", json!("role-1")),
        ("permission_id", json!("perm-1")),
    ]);
    let row_key = "sys_role_permission:perm-1".to_owned();
    let mut conversion = input("sys_role_permission", vec![source_row]);
    conversion
        .tenant_map
        .insert(row_key.clone(), "tenant-a".to_owned());
    let blocked = dry_run(&conversion).expect("missing reference must fail closed in the report");
    assert_eq!(blocked.rows[0].action, "blocked");
    assert_eq!(
        blocked.rows[0].conflict_code.as_deref(),
        Some("missing_reference")
    );

    conversion
        .id_map
        .insert("role-1".to_owned(), "r1".to_owned());
    conversion
        .id_map
        .insert("perm-1".to_owned(), "p1".to_owned());
    let planned = dry_run(&conversion).expect("mapped references must plan");
    assert_eq!(planned.rows[0].action, "planned_derive");
}

#[test]
fn manual_review_reject_and_archive_boundaries_are_explicit() {
    let mut rows = BTreeMap::new();
    rows.insert(
        "sys_user".to_owned(),
        vec![row(&[
            ("user_id", json!("user-1")),
            ("password", json!("secret")),
        ])],
    );
    rows.insert(
        "sys_job".to_owned(),
        vec![row(&[
            ("job_id", json!("job-1")),
            ("invoke_target", json!("unsafe()")),
        ])],
    );
    rows.insert(
        "auth_sessions".to_owned(),
        vec![row(&[
            ("id", json!("session-1")),
            ("jti", json!("token-value")),
        ])],
    );
    let report = dry_run(&ConversionInput {
        rows,
        ..ConversionInput::default()
    })
    .expect("explicit non-migrate boundaries must plan without writes");
    let actions: BTreeMap<_, _> = report
        .rows
        .iter()
        .map(|planned| (planned.source_table.as_str(), planned.action.as_str()))
        .collect();
    assert_eq!(actions["sys_user"], "manual_review");
    assert_eq!(actions["sys_job"], "reject");
    assert_eq!(actions["auth_sessions"], "archive");
    let output = serde_json::to_string(&report).expect("report must serialize");
    assert!(!output.contains("secret"));
    assert!(!output.contains("token-value"));
}

#[test]
fn unknown_table_and_missing_tenant_fail_closed() {
    let unknown = input("not_a_keystone_table", vec![row(&[("id", json!("x"))])]);
    assert!(matches!(
        dry_run(&unknown),
        Err(ConversionError::UnknownTable(table)) if table == "not_a_keystone_table"
    ));

    let missing_tenant = input("sys_role", vec![role_row("role-1", "tenantless")]);
    let report = dry_run(&missing_tenant).expect("missing tenant must produce a blocked plan");
    assert_eq!(report.rows[0].action, "blocked");
    assert_eq!(
        report.rows[0].conflict_code.as_deref(),
        Some("missing_tenant_mapping")
    );
}

#[test]
fn repeated_input_produces_stable_redacted_json() {
    let mut conversion = input(
        "sys_api_key",
        vec![row(&[
            ("id", json!("api-1")),
            ("key_hash", json!("hash-secret-value")),
            ("name", json!("synthetic")),
        ])],
    );
    conversion
        .target_collisions
        .insert("unrelated:value".to_owned());
    let first = dry_run_json(&conversion).expect("first dry-run must serialize");
    let second = dry_run_json(&conversion).expect("second dry-run must serialize");
    assert_eq!(first, second);
    assert!(!first.contains("hash-secret-value"));
    assert!(!first.contains("key_hash"));
}
