use super::{fingerprint, StatusUpdate};

#[test]
fn status_body_is_strict() {
    assert!(serde_json::from_str::<StatusUpdate>(r#"{"status":"active"}"#).is_ok());
    assert!(serde_json::from_str::<StatusUpdate>(r#"{"status":"disabled"}"#).is_ok());
    for invalid in [
        r#"{}"#,
        r#"{"status":"pending"}"#,
        r#"{"status":true}"#,
        r#"{"status":"disabled","organization_id":"org"}"#,
        r#"{"status":"active","status":"disabled"}"#,
    ] {
        assert!(serde_json::from_str::<StatusUpdate>(invalid).is_err());
    }
}

#[test]
fn fingerprint_binds_target_status_and_version() {
    let active: StatusUpdate = serde_json::from_str(r#"{"status":"active"}"#).unwrap();
    let disabled: StatusUpdate = serde_json::from_str(r#"{"status":"disabled"}"#).unwrap();
    let original = fingerprint("user-1", &active, "\"version-1\"");
    assert_eq!(original, fingerprint("user-1", &active, "\"version-1\""));
    assert_ne!(original, fingerprint("user-2", &active, "\"version-1\""));
    assert_ne!(original, fingerprint("user-1", &disabled, "\"version-1\""));
    assert_ne!(original, fingerprint("user-1", &active, "\"version-2\""));
}
