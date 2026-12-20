//! Machine-readable K7 exit matrix checks.
//!
//! This test keeps the stage gate tied to repository evidence. A `passed`
//! entry must name a real Rust acceptance test and all registered operations;
//! pending entries must retain an explicit boundary instead of being treated
//! as a stage pass.

use serde_json::Value;
use std::collections::HashSet;
use std::fs;

const MATRIX: &str = include_str!("../docs/design/fixtures/K7_ACCEPTANCE_MATRIX.json");
const REGISTRY: &str = include_str!("../docs/design/fixtures/K4_API_ROUTE_REGISTRY_CANDIDATE.json");

fn workspace_file(path: &str) -> bool {
    std::path::Path::new(path).is_file()
}

#[test]
fn k7_matrix_is_machine_readable_and_preserves_pending_boundaries() {
    let matrix: Value = serde_json::from_str(MATRIX).expect("K7 matrix must be valid JSON");
    assert_eq!(matrix["schema_version"], 1);
    assert_eq!(matrix["stage"], "K7");
    assert_eq!(matrix["status"], "in_progress");

    let entries = matrix["entries"]
        .as_array()
        .expect("K7 matrix entries must be an array");
    let mut ids = HashSet::new();
    let registry: Value = serde_json::from_str(REGISTRY).expect("K4 registry must be valid JSON");
    let registered_operations = registry["entries"]
        .as_array()
        .expect("K4 registry entries must be an array")
        .iter()
        .filter_map(|entry| entry["operation_id"].as_str())
        .collect::<HashSet<_>>();

    for entry in entries {
        let id = entry["id"].as_str().expect("K7 entry id is required");
        assert!(ids.insert(id), "K7 entry ids must be unique: {id}");
        let status = entry["status"]
            .as_str()
            .expect("K7 entry status is required");
        let boundary = entry["boundary"]
            .as_str()
            .expect("every K7 entry must state its boundary");
        assert!(
            !boundary.trim().is_empty(),
            "K7 boundary must not be empty: {id}"
        );

        match status {
            "passed" => {
                let evidence_test = entry["evidence_test"]
                    .as_str()
                    .unwrap_or_else(|| panic!("passed K7 entry lacks evidence test: {id}"));
                assert!(
                    workspace_file(evidence_test),
                    "missing K7 evidence test: {evidence_test}"
                );
            }
            "pending" => {
                assert!(
                    entry.get("evidence_test").is_none(),
                    "pending K7 entry must not claim an evidence test: {id}"
                );
            }
            other => panic!("unsupported K7 status {other} for {id}"),
        }

        if let Some(migration) = entry["migration"].as_str() {
            assert!(
                workspace_file(migration),
                "missing K7 migration: {migration}"
            );
        }
        if let Some(operations) = entry["required_operations"].as_array() {
            assert!(
                !operations.is_empty(),
                "required operation list must not be empty: {id}"
            );
            for operation in operations {
                let operation = operation
                    .as_str()
                    .unwrap_or_else(|| panic!("operation id must be a string: {id}"));
                assert!(
                    registered_operations.contains(operation),
                    "K7 operation is missing from K4 registry: {operation}"
                );
            }
        }
        assert!(
            entry["acceptance"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
            "K7 entry must list acceptance conditions: {id}"
        );
    }

    assert!(
        entries.iter().any(|entry| entry["status"] == "pending"),
        "K7 must retain at least one explicit pending boundary until the stage exits"
    );
}

#[test]
fn k7_passed_entries_reference_real_migration_or_test_artifacts() {
    let matrix: Value = serde_json::from_str(MATRIX).expect("K7 matrix must be valid JSON");
    for entry in matrix["entries"].as_array().expect("entries") {
        if entry["status"] != "passed" {
            continue;
        }
        let evidence = fs::read_to_string(entry["evidence_test"].as_str().expect("evidence"))
            .expect("passed K7 evidence test must be readable");
        assert!(
            evidence.contains("#[tokio::test]"),
            "K7 evidence must contain a Rust async test"
        );
        if let Some(migration) = entry["migration"].as_str() {
            let migration_sql =
                fs::read_to_string(migration).expect("K7 migration must be readable");
            assert!(
                migration_sql.contains("CREATE TABLE"),
                "K7 migration must create schema objects"
            );
        }
    }
}
