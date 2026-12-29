use super::{fingerprint, StatusUpdate};
use crate::keylo_console::sensitive_write::Object;

#[test]
fn status_and_reason_are_strict() {
    for body in [
        r#"{"status":"disabled"}"#,
        r#"{"status":"revoked","reason":"  reason  "}"#,
    ] {
        assert!(serde_json::from_str::<Object<StatusUpdate>>(body).is_ok());
    }
    for body in [
        r#"{}"#,
        r#"["disabled"]"#,
        r#"{"status":{"disabled":null}}"#,
        r#"{"status":["disabled"]}"#,
        r#"{"status":"active"}"#,
        r#"{"status":"disabled","reason":null}"#,
        r#"{"status":"disabled","reason":"  "}"#,
        r#"{"status":"disabled","reason":"a\u0000b"}"#,
        r#"{"status":"disabled","reason":"a","reason":"b"}"#,
        r#"{"status":"disabled","extra":1}"#,
    ] {
        assert!(
            serde_json::from_str::<Object<StatusUpdate>>(body).is_err(),
            "{body}"
        );
    }
    let long = format!(r#"{{"status":"disabled","reason":"{}"}}"#, "界".repeat(683));
    assert!(serde_json::from_str::<Object<StatusUpdate>>(&long).is_err());
}

#[test]
fn fingerprint_binds_reason_target_status_and_version() {
    let a: StatusUpdate = serde_json::from_str(r#"{"status":"disabled","reason":" a "}"#).unwrap();
    let b: StatusUpdate = serde_json::from_str(r#"{"status":"disabled","reason":"a"}"#).unwrap();
    let c: StatusUpdate = serde_json::from_str(r#"{"status":"revoked","reason":"a"}"#).unwrap();
    let d: StatusUpdate = serde_json::from_str(r#"{"status":"disabled","reason":"b"}"#).unwrap();
    let digest = fingerprint("one", &a, "v1");
    assert_eq!(digest, fingerprint("one", &b, "v1"));
    assert_ne!(digest, fingerprint("one", &c, "v1"));
    assert_ne!(digest, fingerprint("one", &d, "v1"));
    assert_ne!(digest, fingerprint("two", &a, "v1"));
    assert_ne!(digest, fingerprint("one", &a, "v2"));
}
