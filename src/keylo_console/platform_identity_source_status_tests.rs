use super::{fingerprint, StatusUpdate};

#[test]
fn status_body_accepts_only_one_boolean() {
    for body in [r#"{"active":true}"#, r#"{"active":false}"#] {
        assert!(serde_json::from_str::<StatusUpdate>(body).is_ok());
    }
    for body in [
        r#"{}"#,
        r#"{"active":null}"#,
        r#"{"active":"false"}"#,
        r#"{"active":false,"config":{}}"#,
        r#"{"active":true,"active":false}"#,
    ] {
        assert!(serde_json::from_str::<StatusUpdate>(body).is_err());
    }
}

#[test]
fn fingerprint_binds_target_status_and_version() {
    let on: StatusUpdate = serde_json::from_str(r#"{"active":true}"#).unwrap();
    let off: StatusUpdate = serde_json::from_str(r#"{"active":false}"#).unwrap();
    let original = fingerprint("source-1", &on, "\"v1\"");
    assert_eq!(original, fingerprint("source-1", &on, "\"v1\""));
    assert_ne!(original, fingerprint("source-2", &on, "\"v1\""));
    assert_ne!(original, fingerprint("source-1", &off, "\"v1\""));
    assert_ne!(original, fingerprint("source-1", &on, "\"v2\""));
}
