use super::super::organization_policy::RoleRecord;
use super::{edit_etag, EditMember};

fn role() -> RoleRecord {
    RoleRecord {
        id: "role".into(),
        name: "internal-name".into(),
        assignable_to: "user".into(),
        system: false,
        version: 1,
        permissions: vec!["organization.parameters.read".into()],
        owner_organization_id: Some("org".into()),
        organization_role_name: Some("Reader".into()),
        organization_role_status: "active".into(),
    }
}

fn member(id: &str, status: &str) -> EditMember {
    EditMember {
        id: id.into(),
        status: status.into(),
        principal_active: true,
        account_active: true,
    }
}

#[test]
fn edit_version_covers_role_catalog_and_direct_member_identity_and_status() {
    let role = role();
    let catalog = vec!["organization.parameters.read"];
    let members = vec![member("a", "active"), member("b", "suspended")];
    let version = edit_etag("org", &role, &catalog, &members);
    assert_eq!(version.len(), 66);
    assert_ne!(version, edit_etag("other", &role, &catalog, &members));
    assert_ne!(version, edit_etag("org", &role, &[], &members));
    assert_ne!(
        version,
        edit_etag(
            "org",
            &role,
            &catalog,
            &[member("a", "active"), member("c", "suspended")]
        )
    );
    assert_ne!(
        version,
        edit_etag(
            "org",
            &role,
            &catalog,
            &[member("a", "active"), member("b", "active")]
        )
    );
    let mut changed = role.clone();
    changed.version += 1;
    assert_ne!(version, edit_etag("org", &changed, &catalog, &members));
    changed = role.clone();
    changed.organization_role_name = Some("Other".into());
    assert_ne!(version, edit_etag("org", &changed, &catalog, &members));
    changed = role.clone();
    changed.permissions.push("organization.members.read".into());
    assert_ne!(version, edit_etag("org", &changed, &catalog, &members));
}

#[test]
fn edit_version_uses_the_ordered_member_stream() {
    let role = role();
    let a = member("a", "active");
    let b = member("b", "suspended");
    assert_ne!(
        edit_etag("org", &role, &[], &[a.clone(), b.clone()]),
        edit_etag("org", &role, &[], &[b, a]),
    );
}
