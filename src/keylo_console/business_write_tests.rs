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
