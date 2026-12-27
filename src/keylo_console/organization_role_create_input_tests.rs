use super::{CreateRole, RESERVED_NAMES};

#[test]
fn normalizes_names_and_orders_permissions() {
    let input = CreateRole {
        name: "  Support  ".into(),
        permissions: vec![
            "organization.parameters.read".into(),
            "organization.members.read".into(),
        ],
    }
    .normalize()
    .unwrap();
    assert_eq!(input.name, "Support");
    assert_eq!(
        input.permissions,
        ["organization.members.read", "organization.parameters.read"]
    );
}

#[test]
fn rejects_invalid_names_and_permissions() {
    for name in ["", "  ", "a\nb", "a\0b", &"界".repeat(81)] {
        assert!(CreateRole {
            name: name.into(),
            permissions: vec!["organization.members.read".into()],
        }
        .normalize()
        .is_none());
    }
    for name in RESERVED_NAMES {
        assert!(CreateRole {
            name: name.to_uppercase(),
            permissions: vec!["organization.members.read".into()],
        }
        .normalize()
        .is_none());
    }
    for permissions in [
        vec![],
        vec!["organization.members.read", "organization.members.read"],
        vec!["organization.unknown"],
        vec!["platform.accounts.read"],
        vec!["organization.roles.create"],
        vec!["organization.members.roles.write"],
    ] {
        assert!(CreateRole {
            name: "Support".into(),
            permissions: permissions.into_iter().map(str::to_owned).collect(),
        }
        .normalize()
        .is_none());
    }
}

#[test]
fn delegation_catalog_only_contains_currently_held_permissions() {
    use super::super::organization_policy::RolePolicy;
    let policy = RolePolicy::new(
        [
            "organization.roles.create",
            "organization.roles.read",
            "organization.members.roles.write",
            "organization.members.read",
            "platform.accounts.read",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    );
    assert_eq!(
        super::catalog(&policy),
        ["organization.members.read", "organization.roles.read"]
    );
}
