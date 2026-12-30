use super::{allowed_actions, BusinessScope};

#[test]
fn activity_requires_current_read_permission_for_each_scope() {
    let permissions = vec![
        "organization.members.roles.read".into(),
        "organization.invitations.create".into(),
        "organization.dictionaries.read".into(),
        "platform.announcements.read".into(),
    ];
    let actions = allowed_actions(BusinessScope::Organization("org"), &permissions);
    assert!(actions.contains(&"member.roles.replace"));
    assert!(actions.contains(&"invitation.create"));
    assert!(actions.contains(&"dictionary.create"));
    assert!(!actions.contains(&"announcement.publish"));
    assert!(!actions.contains(&"invitation.accept"));
    let platform = allowed_actions(BusinessScope::Platform, &permissions);
    assert!(platform.contains(&"announcement.publish"));
    assert!(!platform.contains(&"member.roles.replace"));
    assert!(!platform.contains(&"dictionary.create"));
}

#[test]
fn account_activity_requires_platform_account_read() {
    let permissions = vec!["platform.accounts.read".into()];
    let platform = allowed_actions(BusinessScope::Platform, &permissions);
    assert!(platform.contains(&"account.enable"));
    assert!(platform.contains(&"account.disable"));
    assert!(platform.contains(&"account.profile.replace"));
    assert!(allowed_actions(BusinessScope::Organization("org"), &permissions).is_empty());
    assert!(allowed_actions(BusinessScope::Platform, &[]).is_empty());
}

#[test]
fn identity_source_activity_requires_platform_read() {
    let permissions = vec!["platform.identity_sources.read".into()];
    let platform = allowed_actions(BusinessScope::Platform, &permissions);
    assert!(platform.contains(&"identity_source.enable"));
    assert!(platform.contains(&"identity_source.disable"));
    assert!(allowed_actions(BusinessScope::Organization("org"), &permissions).is_empty());
    assert!(allowed_actions(BusinessScope::Platform, &[]).is_empty());
}

#[test]
fn certificate_activity_requires_platform_read() {
    let permissions = vec!["platform.private_ca.certificates.read".into()];
    assert!(allowed_actions(BusinessScope::Platform, &permissions).contains(&"certificate.revoke"));
    assert!(allowed_actions(BusinessScope::Platform, &permissions)
        .contains(&"certificate.renewal_recover"));
    assert!(
        !allowed_actions(BusinessScope::Organization("org"), &permissions)
            .contains(&"certificate.revoke")
    );
    assert!(!allowed_actions(BusinessScope::Platform, &[]).contains(&"certificate.revoke"));
}

#[test]
fn trust_domain_activity_requires_platform_read() {
    let permissions = vec!["platform.private_ca.trust_domains.read".into()];
    assert!(
        allowed_actions(BusinessScope::Platform, &permissions).contains(&"trust_domain.disable")
    );
    assert!(
        !allowed_actions(BusinessScope::Organization("org"), &permissions)
            .contains(&"trust_domain.disable")
    );
    assert!(!allowed_actions(BusinessScope::Platform, &[]).contains(&"trust_domain.disable"));
}
