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
    let plan = role_plan(&current, &[], &[], &policy()).unwrap();
    assert_eq!(plan.after, ["custom"]);
    assert_eq!(plan.remove, ["keylo-console-org-member"]);
    let requested = vec![role("custom", false)];
    assert!(role_plan(&current, &["custom".into()], &requested, &policy()).is_err());
}

#[test]
fn rejects_missing_roles_and_protects_only_effective_last_admin() {
    assert!(role_plan(&[], &["unknown".into()], &[], &policy()).is_err());
    let current = vec![role("keylo-console-org-admin", true)];
    let plan = role_plan(&current, &[], &[], &policy()).unwrap();
    assert!(would_remove_last_admin(&plan, "member", &["member".into()]));
    assert!(!would_remove_last_admin(&plan, "member", &["other".into()]));
    assert!(!would_remove_last_admin(
        &plan,
        "member",
        &["member".into(), "other".into()]
    ));
}
