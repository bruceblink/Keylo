use super::{
    organization_policy::{RolePolicy, RoleRecord},
    organization_role_changes::{role_plan, would_remove_last_admin},
};

fn role(id: &str, system: bool) -> RoleRecord {
    RoleRecord {
        id: id.into(),
        name: id.into(),
        assignable_to: "user".into(),
        system,
        version: 1,
        permissions: vec![],
        owner_organization_id: None,
        organization_role_name: None,
        organization_role_status: "active".into(),
    }
}

fn policy() -> RolePolicy {
    RolePolicy::new(
        [
            "organization.roles.read",
            "organization.members.roles.write",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    )
}

#[test]
fn preserves_unmanaged_roles_and_rejects_explicit_protected_roles() {
    let current = vec![
        role("custom", false),
        role("keylo-console-org-member", true),
    ];
    let plan = role_plan(&current, &[], &[], &policy(), "org").unwrap();
    assert_eq!(plan.after, ["custom"]);
    assert_eq!(plan.remove, ["keylo-console-org-member"]);
    let requested = vec![role("custom", false)];
    assert!(role_plan(&current, &["custom".into()], &requested, &policy(), "org").is_err());
}

#[test]
fn rejects_missing_roles_and_protects_only_effective_last_admin() {
    assert!(role_plan(&[], &["unknown".into()], &[], &policy(), "org").is_err());
    let current = vec![role("keylo-console-org-admin", true)];
    let plan = role_plan(&current, &[], &[], &policy(), "org").unwrap();
    assert!(would_remove_last_admin(&plan, "member", &["member".into()]));
    assert!(!would_remove_last_admin(&plan, "member", &["other".into()]));
    assert!(!would_remove_last_admin(
        &plan,
        "member",
        &["member".into(), "other".into()]
    ));
}

#[test]
fn owned_role_assignments_cannot_cross_organization_boundaries() {
    let mut custom = role("owned", false);
    custom.owner_organization_id = Some("org".into());
    custom.organization_role_name = Some("Support".into());
    custom.permissions = vec!["organization.members.read".into()];
    let policy = RolePolicy::new(
        [
            "organization.roles.read",
            "organization.members.roles.write",
            "organization.members.read",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    );
    assert!(role_plan(&[], &["owned".into()], &[custom.clone()], &policy, "org").is_ok());
    assert!(role_plan(&[], &["owned".into()], &[custom.clone()], &policy, "other").is_err());
    let plan = role_plan(&[custom], &[], &[], &policy, "other").unwrap();
    assert_eq!(plan.after, ["owned"]);
    assert!(plan.remove.is_empty());
}
