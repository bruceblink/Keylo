//! K4 候选路由注册表的只读查询验收。
//!
//! 该测试只验证候选登记项可以按稳定标识或 method/path template 查询。
//! 查询结果不代表运行时路由已挂载，也不执行认证或授权。

use keylo::api_registry::{candidate_registry, HttpMethod, RegistryStatus};

#[test]
fn candidate_registry_lookup_matches_operation_and_method_path() {
    let registry = candidate_registry().expect("K4 candidate registry must be valid");

    let operation_entry = registry
        .find_by_operation_id("admin.user.list")
        .expect("registered operation_id must be found");
    assert_eq!(operation_entry.method, HttpMethod::Get);
    assert_eq!(operation_entry.path_template, "/v1/admin/users");
    assert_eq!(operation_entry.status, RegistryStatus::Active);

    let path_entry = registry
        .find_by_method_and_path(HttpMethod::Get, "/v1/admin/users")
        .expect("registered method/path template must be found");
    assert_eq!(path_entry.operation_id, "admin.user.list");
    assert_eq!(path_entry.status, RegistryStatus::Active);
}

#[test]
fn candidate_registry_lookup_rejects_unknown_or_method_mismatched_entries() {
    let registry = candidate_registry().expect("K4 candidate registry must be valid");

    assert!(registry
        .find_by_operation_id("admin.user.unknown")
        .is_none());
    assert!(registry
        .find_by_method_and_path(HttpMethod::Get, "/v1/admin/missing")
        .is_none());
    let create_entry = registry
        .find_by_method_and_path(HttpMethod::Post, "/v1/admin/users")
        .expect("registered POST method/path template must be found");
    assert_eq!(create_entry.operation_id, "admin.user.create");
    assert_eq!(create_entry.status, RegistryStatus::Active);

    assert!(registry
        .find_by_method_and_path(HttpMethod::Patch, "/v1/admin/users")
        .is_none());

    for entry in &registry.entries {
        let queried = registry
            .find_by_operation_id(&entry.operation_id)
            .expect("every candidate operation_id must be queryable");
        assert_eq!(queried.status, RegistryStatus::Active);
    }
}
