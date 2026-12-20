//! Read-only consumer compatibility matrix acceptance.

use keylo::consumer_compatibility::{dry_run_json, load_matrix};
use std::collections::BTreeSet;

#[test]
fn matrix_covers_tracked_consumers_and_pins_external_refs() {
    let matrix = load_matrix().expect("compatibility matrix must validate");
    assert_eq!(matrix.schema_version, 1);
    assert_eq!(matrix.kind, "consumer_compatibility_matrix");
    assert_eq!(matrix.entries.len(), 6);
    let ids: BTreeSet<&str> = matrix
        .entries
        .iter()
        .map(|entry| entry.consumer.as_str())
        .collect();
    assert_eq!(ids.len(), 6);
    assert!(ids.contains("unknown-production-consumers"));
    for entry in &matrix.entries {
        if entry.consumer != "unknown-production-consumers" {
            assert_eq!(entry.source_commit.len(), 40);
            assert!(entry
                .source_commit
                .chars()
                .all(|character| character.is_ascii_hexdigit()));
        }
    }
}

#[test]
fn deferred_consumers_are_not_declared_compatible() {
    let matrix = load_matrix().expect("compatibility matrix must validate");
    for consumer in ["keystone-admin-web", "forgelab"] {
        let entry = matrix
            .entries
            .iter()
            .find(|entry| entry.consumer == consumer)
            .expect("deferred consumer must be listed");
        assert_eq!(entry.decision, "defer");
        assert!(!entry.required_adapters.is_empty());
        assert!(!entry.unverified_boundaries.is_empty());
    }
}

#[test]
fn unknown_production_consumers_require_manual_review() {
    let matrix = load_matrix().expect("compatibility matrix must validate");
    let unknown = matrix
        .entries
        .iter()
        .find(|entry| entry.consumer == "unknown-production-consumers")
        .expect("unknown production entry must be listed");
    assert_eq!(unknown.repository, "unknown");
    assert_eq!(unknown.source_commit, "unknown");
    assert_eq!(unknown.decision, "manual-review");
}

#[test]
fn matrix_json_is_deterministic_and_contains_no_credentials() {
    let first = dry_run_json().expect("first matrix serialization must pass");
    let second = dry_run_json().expect("second matrix serialization must pass");
    assert_eq!(first, second);
    assert!(!first.contains("password"));
    assert!(!first.contains("token"));
    assert!(!first.contains("secret"));
}
