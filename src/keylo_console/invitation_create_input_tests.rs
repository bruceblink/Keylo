use super::{fingerprint, InvitationRequest};

#[test]
fn recipients_are_canonical_and_strict() {
    let request =
        serde_json::from_str::<InvitationRequest>(r#"{"recipient":"  Member+Tag@Example.COM  "}"#)
            .unwrap();
    assert_eq!(
        request.normalize().as_deref(),
        Some("member+tag@example.com")
    );
    for recipient in [
        "",
        "a",
        "a@",
        "@example.com",
        "a@localhost",
        "a..b@example.com",
        "a@-example.com",
        "a@example..com",
        "a@example.com\r\nBcc: x@y.com",
        "Name <a@example.com>",
        "a b@example.com",
    ] {
        let request = InvitationRequest {
            recipient: recipient.into(),
        };
        assert!(request.normalize().is_none(), "{recipient:?}");
    }
    assert!(serde_json::from_str::<InvitationRequest>(
        r#"{"recipient":"a@example.com","role":"admin"}"#
    )
    .is_err());
}

#[test]
fn fingerprint_binds_organization_and_canonical_recipient() {
    let original = fingerprint("org", "a@example.com");
    assert_eq!(original.len(), 64);
    assert_ne!(original, fingerprint("other", "a@example.com"));
    assert_ne!(original, fingerprint("org", "b@example.com"));
}
