//! K4 候选路由注册表的拒绝路径验收。
//!
//! 该测试使用候选登记表的克隆数据构造结构错误，确认校验器拒绝重复项、路径穿越、
//! 缺失挂载构造函数和未审查状态。它不修改 fixture，也不执行运行时授权。

use keylo::api_registry::{
    candidate_registry, CandidateRouteRegistry, RegistryStatus, RouteRegistryError,
};

fn invalid_entry_field(registry: CandidateRouteRegistry, expected_field: &str) {
    let error = registry
        .validate()
        .expect_err("invalid candidate registry must be rejected");
    match error {
        RouteRegistryError::InvalidEntry { field, .. } => assert_eq!(field, expected_field),
        other => panic!("expected invalid entry error for {expected_field}, got {other}"),
    }
}

#[test]
fn candidate_registry_rejects_duplicate_operation_and_method_path() {
    let mut duplicate_operation = candidate_registry().expect("candidate registry must load");
    duplicate_operation.entries[1].operation_id =
        duplicate_operation.entries[0].operation_id.clone();
    assert!(matches!(
        duplicate_operation.validate(),
        Err(RouteRegistryError::DuplicateOperationId(_))
    ));

    let mut duplicate_method_path = candidate_registry().expect("candidate registry must load");
    duplicate_method_path.entries[1].method = duplicate_method_path.entries[0].method;
    duplicate_method_path.entries[1].path_template =
        duplicate_method_path.entries[0].path_template.clone();
    assert!(matches!(
        duplicate_method_path.validate(),
        Err(RouteRegistryError::DuplicateMethodTemplate { .. })
    ));
}

#[test]
fn candidate_registry_rejects_unsafe_paths_missing_mounts_and_unreviewed_status() {
    let mut absolute_source = candidate_registry().expect("candidate registry must load");
    absolute_source.entries[0].source_path = "/tmp/keylo-route.rs".to_owned();
    invalid_entry_field(absolute_source, "source_path");

    let mut traversal_source = candidate_registry().expect("candidate registry must load");
    traversal_source.entries[0].source_path = "../src/startup.rs".to_owned();
    invalid_entry_field(traversal_source, "source_path");

    let mut missing_mount = candidate_registry().expect("candidate registry must load");
    missing_mount.entries[0].mount_constructor = "missing_mount_constructor".to_owned();
    assert!(matches!(
        missing_mount.validate(),
        Err(RouteRegistryError::MissingMountConstructor { .. })
    ));

    let mut deprecated_registry = candidate_registry().expect("candidate registry must load");
    deprecated_registry.status = RegistryStatus::Deprecated;
    assert!(matches!(
        deprecated_registry.validate(),
        Err(RouteRegistryError::InvalidMetadata {
            field: "status",
            ..
        })
    ));

    let mut deprecated_entry = candidate_registry().expect("candidate registry must load");
    deprecated_entry.entries[0].status = RegistryStatus::Deprecated;
    invalid_entry_field(deprecated_entry, "status");
}

#[test]
fn candidate_registry_rejects_missing_runtime_route_declaration() {
    let mut registry = candidate_registry().expect("candidate registry must load");
    let entry = registry
        .entries
        .iter_mut()
        .find(|entry| entry.operation_id == "admin.user.list")
        .expect("admin user list entry must exist");
    entry.route_declaration = "get(missing_handler)".to_string();

    let error = registry
        .validate()
        .expect_err("missing source route declaration must be rejected");
    assert!(error.to_string().contains("route declaration"));
}
