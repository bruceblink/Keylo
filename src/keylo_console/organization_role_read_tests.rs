use super::{can_read_role_members, valid_path};

#[test]
fn rejects_control_characters_in_organization_and_role_ids() {
    assert!(valid_path("org-1", "role-1"));
    for (organization, role) in [
        ("", "role-1"),
        ("org-1", ""),
        ("org\0x", "role-1"),
        ("org-1", "role\nx"),
    ] {
        assert!(!valid_path(organization, role));
    }
}

#[test]
fn requires_all_three_permissions_to_list_role_members() {
    use super::super::organization_policy::RolePolicy;
    let permissions = [
        "organization.roles.read",
        "organization.members.read",
        "organization.members.roles.read",
    ];
    let policy = RolePolicy::new(permissions.iter().map(|p| p.to_string()).collect());
    assert!(can_read_role_members(&policy));
    for missing in permissions {
        let policy = RolePolicy::new(
            permissions
                .iter()
                .filter(|p| **p != missing)
                .map(|p| p.to_string())
                .collect(),
        );
        assert!(!can_read_role_members(&policy));
    }
    assert!(!can_read_role_members(&RolePolicy::new(
        ["organization.roles.read".into()].into()
    )));
}
