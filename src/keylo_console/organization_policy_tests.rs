use super::organization_policy::{assignment_view, role_view, RolePolicy, RoleRecord};

fn role(id: &str, assignable: &str, permissions: &[&str]) -> RoleRecord {
    RoleRecord {
        id: id.into(),
        name: id.into(),
        assignable_to: assignable.into(),
        system: true,
        version: 1,
        permissions: permissions.iter().map(|p| (*p).into()).collect(),
    }
}

fn policy(permissions: &[&str]) -> RolePolicy {
    RolePolicy::new(permissions.iter().map(|p| (*p).into()).collect())
}

#[test]
fn management_requires_write_and_all_role_permissions() {
    let admin = role(
        "keylo-console-org-admin",
        "user",
        &["organization.members.read"],
    );
    let reader = policy(&["organization.roles.read", "organization.members.read"]);
    assert!(!role_view(&admin, &reader).unwrap().grantable);
    let writer = policy(&[
        "organization.roles.read",
        "organization.members.roles.write",
        "organization.members.read",
    ]);
    assert!(role_view(&admin, &writer).unwrap().grantable);
    let elevated = role("keylo-console-org-admin", "user", &["admin.full"]);
    assert!(!role_view(&elevated, &writer).unwrap().grantable);
    let custom = role("custom", "user", &[]);
    assert!(!role_view(&custom, &writer).unwrap().removable);
}

#[test]
fn unknown_permissions_are_hidden_and_prevent_delegation() {
    let role = role(
        "keylo-console-org-admin",
        "user",
        &[
            "organization.members.read",
            "organization.unknown",
            "admin.full",
        ],
    );
    let writer = policy(&[
        "organization.roles.read",
        "organization.members.roles.write",
        "organization.members.read",
        "organization.unknown",
        "admin.full",
    ]);
    let view = role_view(&role, &writer).unwrap();
    assert_eq!(view.permissions, vec!["organization.members.read"]);
    assert!(!view.grantable);
    assert!(!view.removable);
}

#[test]
fn protected_assignments_hide_unreadable_and_nonhuman_roles() {
    let roles = vec![
        role("keylo-console-org-member", "user", &[]),
        role("custom", "user", &[]),
        role("service-role", "service", &[]),
    ];
    let hidden = assignment_view("org", "member", &roles, &policy(&[]));
    assert!(hidden.body.role_ids.is_empty());
    assert!(hidden.body.protected_roles.is_empty());
    assert!(hidden.body.has_protected_roles);
    let visible = assignment_view(
        "org",
        "member",
        &roles,
        &policy(&["organization.roles.read"]),
    );
    assert_eq!(visible.body.protected_roles.len(), 2);
    assert!(visible.body.has_protected_roles);
    assert_ne!(hidden.etag, visible.etag);
}

#[test]
fn etag_changes_for_hidden_roles_and_role_metadata() {
    let mut roles = vec![role("hidden", "service", &[])];
    let first = assignment_view("org", "member", &roles, &policy(&[])).etag;
    roles[0].version += 1;
    let second = assignment_view("org", "member", &roles, &policy(&[])).etag;
    assert_ne!(first, second);
    roles[0]
        .permissions
        .push("organization.members.read".into());
    assert_ne!(
        second,
        assignment_view("org", "member", &roles, &policy(&[])).etag
    );
}
