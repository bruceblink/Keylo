//! K4 候选路由注册表的结构验收。
//!
//! 该测试只核对登记范围内的字段、唯一性和源码构造函数存在。
//! 它不把候选登记表解释为完整运行时路由覆盖或授权验收。

use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const REGISTRY_JSON: &str =
    include_str!("../docs/design/fixtures/K4_API_ROUTE_REGISTRY_CANDIDATE.json");

const ACCESS_TYPES: &[&str] = &[
    "public",
    "authenticated",
    "user",
    "admin",
    "platform_admin",
    "service",
    "customer_support",
    "setup",
];
const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];
const ORGANIZATION_SCOPES: &[&str] = &["none", "active", "path_resource"];

#[derive(Debug, Deserialize)]
struct Registry {
    schema_version: u32,
    scope: String,
    status: String,
    entries: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    operation_id: String,
    method: String,
    path_template: String,
    access_type: String,
    required_permissions: Vec<String>,
    organization_scope: String,
    application_scope: String,
    handler_module: String,
    mount_constructor: String,
    source_path: String,
    status: String,
}

fn registry() -> Registry {
    serde_json::from_str(REGISTRY_JSON).expect("K4 candidate registry must be valid JSON")
}

#[test]
fn candidate_registry_has_unique_operations_and_templates() {
    let registry = registry();
    assert_eq!(registry.schema_version, 1);
    assert_eq!(registry.scope, "candidate_mount_groups");
    assert_eq!(registry.status, "review_required");
    assert!(!registry.entries.is_empty());

    let operation_ids = registry
        .entries
        .iter()
        .map(|entry| entry.operation_id.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        operation_ids.len(),
        registry.entries.len(),
        "operation_id values must be unique"
    );

    let method_templates = registry
        .entries
        .iter()
        .map(|entry| (entry.method.as_str(), entry.path_template.as_str()))
        .collect::<HashSet<_>>();
    assert_eq!(
        method_templates.len(),
        registry.entries.len(),
        "method/path_template pairs must be unique"
    );
}

#[test]
fn candidate_registry_entries_reference_known_mount_groups() {
    let registry = registry();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut access_types = HashSet::new();

    for entry in &registry.entries {
        assert!(
            HTTP_METHODS.contains(&entry.method.as_str()),
            "unsupported HTTP method: {}",
            entry.method
        );
        assert!(
            entry.path_template.starts_with('/'),
            "path template must start with '/': {}",
            entry.path_template
        );
        assert!(
            ACCESS_TYPES.contains(&entry.access_type.as_str()),
            "unknown access type: {}",
            entry.access_type
        );
        assert!(
            ORGANIZATION_SCOPES.contains(&entry.organization_scope.as_str()),
            "unknown organization scope: {}",
            entry.organization_scope
        );
        assert!(!entry.application_scope.trim().is_empty());
        assert!(!entry.handler_module.trim().is_empty());
        assert_eq!(entry.status, "review_required");

        let source = root.join(&entry.source_path);
        assert!(
            source.is_file(),
            "source path does not exist: {}",
            entry.source_path
        );
        let source_text = fs::read_to_string(&source)
            .unwrap_or_else(|error| panic!("read {}: {error}", entry.source_path));
        assert!(
            source_text.contains(&entry.mount_constructor),
            "{} is not present in {}",
            entry.mount_constructor,
            entry.source_path
        );
        for permission in &entry.required_permissions {
            assert!(!permission.trim().is_empty());
        }
        access_types.insert(entry.access_type.as_str());
    }

    assert_eq!(access_types.len(), ACCESS_TYPES.len());
    for access_type in ACCESS_TYPES {
        assert!(
            access_types.contains(access_type),
            "candidate registry must cover {access_type}"
        );
    }
}
