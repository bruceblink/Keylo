use super::{fingerprint, StatusUpdate};
use crate::keylo_console::sensitive_write::Object;

#[test]
fn only_disabled_status_is_accepted() {
    assert!(serde_json::from_str::<StatusUpdate>(r#"{"status":"disabled"}"#).is_ok());
    for body in [
        r#"{}"#,
        r#"{"status":"active"}"#,
        r#"{"status":"retired"}"#,
        r#"{"status":false}"#,
        r#"{"status":"disabled","reason":"x"}"#,
        r#"{"status":"disabled","status":"disabled"}"#,
        r#"{"status":{"disabled":null}}"#,
        r#"{"status":["disabled"]}"#,
        r#"["disabled"]"#,
    ] {
        assert!(serde_json::from_str::<Object<StatusUpdate>>(body).is_err());
    }
}

#[test]
fn fingerprint_binds_domain_and_version() {
    let input: StatusUpdate = serde_json::from_str(r#"{"status":"disabled"}"#).unwrap();
    let original = fingerprint("domain-1", &input, "\"v1\"");
    assert_eq!(original, fingerprint("domain-1", &input, "\"v1\""));
    assert_ne!(original, fingerprint("domain-2", &input, "\"v1\""));
    assert_ne!(original, fingerprint("domain-1", &input, "\"v2\""));
}
