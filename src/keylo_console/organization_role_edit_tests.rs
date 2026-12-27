use super::super::organization_role_create_input::CreateRole;
use super::fingerprint;

fn input(name: &str, permissions: &[&str]) -> CreateRole {
    CreateRole {
        name: name.into(),
        permissions: permissions.iter().map(|p| (*p).into()).collect(),
    }
    .normalize()
    .unwrap()
}

#[test]
fn edit_fingerprint_binds_role_organization_version_and_normalized_content() {
    let first = input(
        " Reader ",
        &["organization.parameters.read", "organization.members.read"],
    );
    let second = input(
        "Reader",
        &["organization.members.read", "organization.parameters.read"],
    );
    let digest = fingerprint("org", "role", "version", &first);
    assert_eq!(digest, fingerprint("org", "role", "version", &second));
    assert_ne!(digest, fingerprint("other", "role", "version", &first));
    assert_ne!(digest, fingerprint("org", "other", "version", &first));
    assert_ne!(digest, fingerprint("org", "role", "other", &first));
    assert_ne!(
        digest,
        fingerprint(
            "org",
            "role",
            "version",
            &input("Other", &["organization.members.read"])
        )
    );
}
