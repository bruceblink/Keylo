use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

fn manifest() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs/design/fixtures/KEYLO_EXTERNAL_CONSUMER_MANIFEST.json");
    let text = fs::read_to_string(path).expect("read external consumer manifest");
    serde_json::from_str(&text).expect("parse external consumer manifest")
}

#[test]
fn manifest_keeps_known_consumers_and_unknown_production_boundary() {
    let data = manifest();
    assert_eq!(data["schema_version"], 1);
    assert_eq!(data["repository"], "bruceblink/Keylo");

    let consumers = data["consumers"].as_array().expect("consumer array");
    assert!(consumers.len() >= 5);

    let ids: HashSet<&str> = consumers
        .iter()
        .map(|consumer| consumer["id"].as_str().expect("consumer id"))
        .collect();
    assert_eq!(ids.len(), consumers.len(), "consumer ids must be unique");
    for required in [
        "keylo-oidc-samples",
        "keystone-admin-web",
        "keystone-native",
        "forgelab",
        "unknown-production-consumers",
    ] {
        assert!(ids.contains(required), "missing consumer {required}");
    }
    assert!(!ids.contains("keylo-setup-web"));

    let unknown = consumers
        .iter()
        .find(|consumer| consumer["id"] == "unknown-production-consumers")
        .expect("unknown production consumer boundary");
    assert_eq!(unknown["status"], "unresolved_external_inventory");
    assert_eq!(unknown["evidence_level"], "unknown");
    assert_eq!(unknown["requires_approval"], true);
    assert!(unknown["source_paths"]
        .as_array()
        .expect("unknown source paths")
        .is_empty());
}

#[test]
fn tracked_consumers_reference_existing_repository_paths() {
    let data = manifest();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for consumer in data["consumers"].as_array().expect("consumer array") {
        if consumer["status"] != "tracked_source_reviewed" {
            continue;
        }
        for source_path in consumer["source_paths"].as_array().expect("source paths") {
            let source_path = source_path.as_str().expect("source path");
            assert!(
                root.join(source_path).exists(),
                "tracked consumer path does not exist: {source_path}"
            );
        }
    }
}

#[test]
fn external_references_keep_repository_and_commit_evidence() {
    let data = manifest();
    for consumer in data["consumers"].as_array().expect("consumer array") {
        if consumer["status"] != "external_repo_reference" {
            continue;
        }
        assert!(consumer["repository"].as_str().is_some());
        assert!(consumer["source_commit"].as_str().is_some_and(|commit| {
            commit.len() == 40
                && commit
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
        }));
    }
}
