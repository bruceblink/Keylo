use super::{fingerprint, RevocationInput};

fn input(reason: &str) -> RevocationInput {
    serde_json::from_value::<RevocationInput>(serde_json::json!({"reason":reason}))
        .unwrap()
        .validate()
        .unwrap()
}

#[test]
fn reason_is_required_strict_and_limited_in_utf8_bytes() {
    for body in [
        r#"{}"#,
        r#"{"reason":null}"#,
        r#"{"reason":7}"#,
        r#"{"reason":"x","status":"revoked"}"#,
        r#"{"reason":"x","reason":"y"}"#,
    ] {
        assert!(serde_json::from_str::<RevocationInput>(body).is_err());
    }
    for reason in ["", "  \n ", "a\0b", &"证".repeat(683)] {
        let parsed: RevocationInput =
            serde_json::from_value(serde_json::json!({"reason":reason})).unwrap();
        assert!(parsed.validate().is_err());
    }
    assert_eq!(input("  reason  ").reason, "reason");
    assert_eq!(input(&"a".repeat(2048)).reason.len(), 2048);
}

#[test]
fn fingerprint_binds_reason_target_and_version() {
    let original = fingerprint("cert-1", &input("reason"), "\"v1\"");
    assert_eq!(
        original,
        fingerprint("cert-1", &input(" reason "), "\"v1\"")
    );
    assert_ne!(original, fingerprint("cert-2", &input("reason"), "\"v1\""));
    assert_ne!(original, fingerprint("cert-1", &input("other"), "\"v1\""));
    assert_ne!(original, fingerprint("cert-1", &input("reason"), "\"v2\""));
}
