use super::organization_policy::{assignment_view, role_view, RolePolicy, RoleRecord};

fn role(id: &str, assignable: &str, permissions: &[&str]) -> RoleRecord {
    RoleRecord {
        id: id.into(),
        name: id.into(),
        assignable_to: assignable.into(),
        system: true,
        version: 1,
        permissions: permissions.iter().map(|p| (*p).into()).collect(),
        owner_organization_id: None,
        organization_role_name: None,
        organization_role_status: "active".into(),
    }
}

#[test]
fn disabled_owned_roles_remain_visible_but_cannot_be_assigned() {
    let mut custom = role("custom", "user", &["organization.members.read"]);
    custom.system = false;
    custom.owner_organization_id = Some("org".into());
    custom.organization_role_name = Some("Support".into());
    custom.organization_role_status = "disabled".into();
    let writer = policy(&[
        "organization.roles.read",
        "organization.members.roles.write",
        "organization.members.read",
    ]);
    let view = role_view(&custom, &writer, "org").unwrap();
    assert_eq!(view.status, "disabled");
    assert_eq!(view.restriction_reason, Some("role_disabled"));
    assert!(!view.grantable && !view.removable);
    let assignment = assignment_view("org", "member", &[custom], &writer);
    assert!(assignment.body.role_ids.is_empty());
    assert!(assignment.body.has_protected_roles);
    assert_eq!(assignment.body.protected_roles.len(), 1);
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
    assert!(!role_view(&admin, &reader, "org").unwrap().grantable);
    let writer = policy(&[
        "organization.roles.read",
        "organization.members.roles.write",
        "organization.members.read",
    ]);
    assert!(role_view(&admin, &writer, "org").unwrap().grantable);
    let elevated = role("keylo-console-org-admin", "user", &["admin.full"]);
    assert!(!role_view(&elevated, &writer, "org").unwrap().grantable);
    let custom = role("custom", "user", &[]);
    assert!(!role_view(&custom, &writer, "org").unwrap().removable);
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
    let view = role_view(&role, &writer, "org").unwrap();
    assert_eq!(view.permissions, vec!["organization.members.read"]);
    assert!(!view.grantable);
    assert!(!view.removable);
}

#[test]
fn owned_roles_are_visible_and_delegable_only_in_their_organization() {
    let mut custom = role("internal-id", "user", &["organization.members.read"]);
    custom.system = false;
    custom.owner_organization_id = Some("org".into());
    custom.organization_role_name = Some("Support".into());
    let writer = policy(&[
        "organization.roles.read",
        "organization.members.roles.write",
        "organization.members.read",
        "organization.parameters.read",
    ]);
    let view = role_view(&custom, &writer, "org").unwrap();
    assert_eq!(view.name, "Support");
    assert!(view.grantable && view.removable);
    assert_eq!(
        serde_json::to_value(view).unwrap()["owner_organization_id"],
        "org"
    );
    assert!(role_view(&custom, &writer, "other").is_none());
    let before = assignment_view("org", "member", &[custom.clone()], &writer).etag;
    custom.organization_role_name = Some("Support team".into());
    let renamed = assignment_view("org", "member", &[custom.clone()], &writer).etag;
    assert_ne!(before, renamed);
    custom.owner_organization_id = Some("other".into());
    assert_ne!(
        renamed,
        assignment_view("org", "member", &[custom], &writer).etag
    );
}

#[test]
fn shared_role_views_omit_the_owner() {
    let shared = role("keylo-console-org-member", "user", &[]);
    let view = role_view(&shared, &policy(&["organization.roles.read"]), "org").unwrap();
    assert!(serde_json::to_value(view)
        .unwrap()
        .get("owner_organization_id")
        .is_none());
}

#[test]
fn owned_roles_cannot_delegate_empty_unknown_or_role_management_permissions() {
    let mut custom = role("internal-id", "user", &[]);
    custom.system = false;
    custom.owner_organization_id = Some("org".into());
    custom.organization_role_name = Some("Support".into());
    let writer = policy(&[
        "organization.roles.read",
        "organization.members.roles.write",
        "organization.members.read",
        "organization.parameters.read",
        "unknown.permission",
    ]);
    for permissions in [
        vec![],
        vec!["unknown.permission"],
        vec!["organization.members.roles.write"],
        vec!["organization.dictionaries.write"],
    ] {
        custom.permissions = permissions.into_iter().map(str::to_owned).collect();
        let view = role_view(&custom, &writer, "org").unwrap();
        assert!(!view.grantable && !view.removable);
    }
    custom.permissions = vec!["organization.members.read".into()];
    custom.system = true;
    assert!(!role_view(&custom, &writer, "org").unwrap().grantable);
    custom.system = false;
    custom.assignable_to = "all".into();
    assert!(!role_view(&custom, &writer, "org").unwrap().grantable);
}

#[test]
fn owned_roles_cannot_delegate_role_edit_permission() {
    let mut custom = role("custom", "user", &["organization.roles.write"]);
    custom.system = false;
    custom.owner_organization_id = Some("org".into());
    custom.organization_role_name = Some("Editor".into());
    let writer = policy(&[
        "organization.roles.read",
        "organization.roles.write",
        "organization.members.roles.write",
    ]);
    let view = role_view(&custom, &writer, "org").unwrap();
    assert!(!view.grantable && !view.removable);
    assert!(!super::organization_policy::delegable_permission(
        "organization.roles.write"
    ));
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
