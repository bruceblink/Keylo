use super::{AcceptInvitation, Credential};

#[test]
fn accepts_only_canonical_credentials() {
    let token = "A".repeat(43);
    assert!(Credential::parse(&token).is_some());
    assert!(Credential::parse("").is_none());
    assert!(Credential::parse(&"A".repeat(42)).is_none());
    assert!(Credential::parse(&format!("{}=", "A".repeat(42))).is_none());
    assert!(Credential::parse(&format!("{}B", "A".repeat(42))).is_none());
}

#[test]
fn requires_strict_input_and_new_account_policy() {
    let request: AcceptInvitation = serde_json::from_value(serde_json::json!({
        "invitation_credential": "example", "username": "member", "password": "Valid-pass1"
    }))
    .unwrap();
    assert!(request.validate_account().is_ok());
    assert!(
        serde_json::from_value::<AcceptInvitation>(serde_json::json!({
            "invitation_credential": "example", "username": "member", "password": "Valid-pass1",
            "recipient": "other@example.com"
        }))
        .is_err()
    );
    for (username, password) in [
        (" member", "Valid-pass1"),
        ("member", "weak"),
        ("member\n", "Valid-pass1"),
    ] {
        let request = AcceptInvitation {
            invitation_credential: "example".into(),
            username: username.into(),
            password: password.into(),
        };
        assert!(request.validate_account().is_err());
    }
}
