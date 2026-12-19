//! K4 角色继承和组合候选模型验收。
//!
//! 测试只验证纯 Rust 图模型，不连接数据库，也不改变运行时授权。

use keylo::rbac_role_graph::{PermissionName, RoleGraph, RoleGraphError, RoleId};

fn role(value: &str) -> RoleId {
    RoleId::new(value).expect("synthetic role identifier must be valid")
}

fn permission(value: &str) -> PermissionName {
    PermissionName::new(value).expect("synthetic permission identifier must be valid")
}

#[test]
fn multi_level_inheritance_collects_sorted_permissions() {
    let mut graph = RoleGraph::new(8).expect("positive role budget");
    let base = role("base");
    let manager = role("manager");
    let administrator = role("administrator");
    for current in [&base, &manager, &administrator] {
        graph.add_role(current.clone()).expect("register role");
    }

    let read = permission("resource.read");
    let write = permission("resource.write");
    let manage = permission("resource.manage");
    for current in [&read, &write, &manage] {
        graph
            .add_permission(current.clone())
            .expect("register permission");
    }
    graph
        .grant_direct_permission(&base, &read)
        .expect("grant base permission");
    graph
        .grant_direct_permission(&manager, &write)
        .expect("grant manager permission");
    graph
        .grant_direct_permission(&administrator, &manage)
        .expect("grant administrator permission");
    graph
        .add_inheritance(&base, &manager)
        .expect("base permissions flow to manager");
    graph
        .add_inheritance(&manager, &administrator)
        .expect("manager permissions flow to administrator");

    let effective = graph
        .effective_permissions(&administrator)
        .expect("permission closure must succeed");
    assert_eq!(
        effective
            .iter()
            .map(PermissionName::as_str)
            .collect::<Vec<_>>(),
        vec!["resource.manage", "resource.read", "resource.write"]
    );
}

#[test]
fn multiple_parents_compose_and_empty_roles_default_to_deny() {
    let mut graph = RoleGraph::new(8).expect("positive role budget");
    let read_role = role("read");
    let write_role = role("write");
    let composite = role("composite");
    let empty = role("empty");
    for current in [&read_role, &write_role, &composite, &empty] {
        graph.add_role(current.clone()).expect("register role");
    }
    let read = permission("read");
    let write = permission("write");
    graph
        .add_permission(read.clone())
        .expect("register read permission");
    graph
        .add_permission(write.clone())
        .expect("register write permission");
    graph
        .grant_direct_permission(&read_role, &read)
        .expect("grant read role");
    graph
        .grant_direct_permission(&write_role, &write)
        .expect("grant write role");
    graph
        .add_inheritance(&read_role, &composite)
        .expect("compose read role");
    graph
        .add_inheritance(&write_role, &composite)
        .expect("compose write role");

    let effective = graph
        .effective_permissions(&composite)
        .expect("composite permission closure must succeed");
    assert_eq!(
        effective
            .iter()
            .map(PermissionName::as_str)
            .collect::<Vec<_>>(),
        vec!["read", "write"]
    );
    assert!(graph
        .effective_permissions(&empty)
        .expect("empty role must be evaluated")
        .is_empty());
}

#[test]
fn duplicate_and_cyclic_inheritance_edges_are_rejected() {
    let mut graph = RoleGraph::new(8).expect("positive role budget");
    let role_a = role("a");
    let role_b = role("b");
    let role_c = role("c");
    for current in [&role_a, &role_b, &role_c] {
        graph.add_role(current.clone()).expect("register role");
    }
    graph
        .add_inheritance(&role_a, &role_b)
        .expect("first edge must succeed");
    assert!(matches!(
        graph.add_inheritance(&role_a, &role_b),
        Err(RoleGraphError::DuplicateInheritance { .. })
    ));
    graph
        .add_inheritance(&role_b, &role_c)
        .expect("second edge must succeed");
    assert!(matches!(
        graph.add_inheritance(&role_c, &role_a),
        Err(RoleGraphError::InheritanceCycle { .. })
    ));
    assert!(matches!(
        graph.add_inheritance(&role_a, &role_a),
        Err(RoleGraphError::InheritanceCycle { .. })
    ));
}

#[test]
fn unknown_roles_and_permissions_are_rejected() {
    assert!(matches!(
        RoleId::new("  "),
        Err(RoleGraphError::EmptyIdentifier { .. })
    ));
    assert!(matches!(
        PermissionName::new(""),
        Err(RoleGraphError::EmptyIdentifier { .. })
    ));
    let mut graph = RoleGraph::new(4).expect("positive role budget");
    let known_role = role("known");
    let unknown_role = role("unknown");
    let known_permission = permission("known.read");
    let unknown_permission = permission("unknown.read");
    graph
        .add_role(known_role.clone())
        .expect("register known role");
    graph
        .add_permission(known_permission.clone())
        .expect("register known permission");
    assert!(matches!(
        graph.add_role(known_role.clone()),
        Err(RoleGraphError::DuplicateRole(_))
    ));
    assert!(matches!(
        graph.add_permission(known_permission.clone()),
        Err(RoleGraphError::DuplicatePermission(_))
    ));

    assert!(matches!(
        graph.grant_direct_permission(&known_role, &unknown_permission),
        Err(RoleGraphError::UnknownPermission(_))
    ));
    assert!(matches!(
        graph.grant_direct_permission(&unknown_role, &known_permission),
        Err(RoleGraphError::UnknownRole(_))
    ));
    assert!(matches!(
        graph.effective_permissions(&unknown_role),
        Err(RoleGraphError::UnknownRole(_))
    ));
    assert!(matches!(
        graph.add_inheritance(&unknown_role, &known_role),
        Err(RoleGraphError::UnknownRole(_))
    ));
}

#[test]
fn role_and_traversal_budgets_are_explicit() {
    assert!(matches!(
        RoleGraph::new(0),
        Err(RoleGraphError::InvalidBudget)
    ));
    let mut graph = RoleGraph::new(2).expect("positive role budget");
    let first = role("first");
    let second = role("second");
    let third = role("third");
    graph.add_role(first.clone()).expect("register first role");
    graph
        .add_role(second.clone())
        .expect("register second role");
    assert!(matches!(
        graph.add_role(third),
        Err(RoleGraphError::BudgetExceeded { limit: 2 })
    ));

    let permission = permission("read");
    graph
        .add_permission(permission.clone())
        .expect("register permission");
    graph
        .grant_direct_permission(&first, &permission)
        .expect("grant permission");
    graph
        .add_inheritance(&first, &second)
        .expect("add inheritance");
    assert!(matches!(
        graph.effective_permissions_with_budget(&second, 0),
        Err(RoleGraphError::InvalidBudget)
    ));
    assert!(matches!(
        graph.effective_permissions_with_budget(&second, 1),
        Err(RoleGraphError::BudgetExceeded { limit: 1 })
    ));
}
