use super::{BusinessBinding, BusinessScope, PlatformStepUpBinding, StepUpBinding};

#[test]
fn platform_and_organization_bindings_cannot_collide() {
    let platform = BusinessBinding::Platform(PlatformStepUpBinding {
        operation: "dictionary.replace".into(),
        target: "colors".into(),
        content_digest: "a".repeat(64),
        version: "v1".into(),
        idempotency_key: "operation-123456".into(),
    });
    let organization = BusinessBinding::Organization(StepUpBinding {
        organization_id: "platform".into(),
        operation: "dictionary.replace".into(),
        target: "colors".into(),
        content_digest: "a".repeat(64),
        version: "v1".into(),
        idempotency_key: "operation-123456".into(),
    });
    assert_ne!(platform.digest(), organization.digest());
    assert!(platform.digest().is_some());
}

#[test]
fn scope_keeps_platform_and_organization_distinct() {
    assert_eq!(BusinessScope::Platform.organization_id(), None);
    assert_eq!(
        BusinessScope::Organization("org-1").organization_id(),
        Some("org-1")
    );
}

#[test]
fn account_status_requires_read_and_write_permissions() {
    let read = "platform.accounts.read".to_owned();
    let write = "platform.accounts.write".to_owned();
    assert!(!super::platform_allows(std::slice::from_ref(&read), &write));
    assert!(!super::platform_allows(
        std::slice::from_ref(&write),
        &write
    ));
    assert!(super::platform_allows(&[read, write.clone()], &write));
}

#[test]
fn identity_source_status_requires_both_permissions() {
    let read = "platform.identity_sources.read".to_owned();
    let write = "platform.identity_sources.write".to_owned();
    assert!(!super::platform_allows(std::slice::from_ref(&read), &write));
    assert!(!super::platform_allows(
        std::slice::from_ref(&write),
        &write
    ));
    assert!(super::platform_allows(&[read, write.clone()], &write));
}

#[test]
fn certificate_revocation_requires_both_permissions() {
    let read = "platform.private_ca.certificates.read".to_owned();
    let write = "platform.private_ca.certificates.write".to_owned();
    assert!(!super::platform_allows(std::slice::from_ref(&read), &write));
    assert!(!super::platform_allows(
        std::slice::from_ref(&write),
        &write
    ));
    assert!(super::platform_allows(&[read, write.clone()], &write));
}

#[test]
fn trust_domain_disable_requires_both_permissions() {
    let read = "platform.private_ca.trust_domains.read".to_owned();
    let write = "platform.private_ca.trust_domains.write".to_owned();
    assert!(!super::platform_allows(std::slice::from_ref(&read), &write));
    assert!(!super::platform_allows(
        std::slice::from_ref(&write),
        &write
    ));
    assert!(super::platform_allows(&[read, write.clone()], &write));
}
