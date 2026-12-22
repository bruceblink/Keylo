//! K4 候选路由注册表的结构验收。
//!
//! 该测试只核对登记范围内的字段、唯一性和源码构造函数存在。
//! 它不把候选登记表解释为完整运行时路由覆盖或授权验收。

use keylo::api_registry::{candidate_registry, AccessType, HttpMethod, OrganizationScope};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[test]
fn candidate_registry_has_unique_operations_and_templates() {
    let registry = candidate_registry().expect("K4 candidate registry must be valid");
    assert_eq!(registry.schema_version, 1);
    assert_eq!(registry.scope, "candidate_mount_groups");
    assert_eq!(registry.status.as_str(), "active");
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
        .map(|entry| (entry.method, entry.path_template.as_str()))
        .collect::<HashSet<_>>();
    assert_eq!(
        method_templates.len(),
        registry.entries.len(),
        "method/path_template pairs must be unique"
    );
}

#[test]
fn candidate_registry_entries_reference_known_mount_groups() {
    let registry = candidate_registry().expect("K4 candidate registry must be valid");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut access_types = HashSet::new();

    for entry in &registry.entries {
        assert!(
            HttpMethod::ALL.contains(&entry.method),
            "unsupported HTTP method: {}",
            entry.method.as_str()
        );
        assert!(
            entry.path_template.starts_with('/'),
            "path template must start with '/': {}",
            entry.path_template
        );
        assert!(AccessType::ALL.contains(&entry.access_type));
        assert!(OrganizationScope::ALL.contains(&entry.organization_scope));
        assert!(!entry.application_scope.trim().is_empty());
        assert!(!entry.handler_module.trim().is_empty());
        assert_eq!(entry.status.as_str(), "active");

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
        access_types.insert(entry.access_type);
    }

    // `machine` is a reserved access boundary until the dedicated mTLS route
    // registry slice is mounted. Existing route entries must still cover every
    // currently registered access type.
    let registered_access_types = AccessType::ALL
        .into_iter()
        .filter(|access_type| *access_type != AccessType::Machine)
        .collect::<Vec<_>>();
    assert_eq!(access_types.len(), registered_access_types.len());
    for access_type in registered_access_types {
        assert!(
            access_types.contains(&access_type),
            "candidate registry must cover {}",
            access_type.as_str()
        );
    }
}
