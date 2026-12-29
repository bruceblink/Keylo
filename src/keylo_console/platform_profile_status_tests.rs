use super::{fingerprint, StatusUpdate};
use crate::keylo_console::sensitive_write::Object;

#[test]
fn only_active_object_is_accepted() {
    assert!(serde_json::from_str::<Object<StatusUpdate>>(r#"{"status":"active"}"#).is_ok());
    for body in [
        r#"{}"#,
        r#"["active"]"#,
        r#"{"status":{"active":null}}"#,
        r#"{"status":["active"]}"#,
        r#"{"status":"draft"}"#,
        r#"{"status":"active","extra":1}"#,
        r#"{"status":"active","status":"active"}"#,
    ] {
        assert!(serde_json::from_str::<Object<StatusUpdate>>(body).is_err());
    }
}

#[test]
fn fingerprint_binds_profile_and_version() {
    let input: StatusUpdate = serde_json::from_str(r#"{"status":"active"}"#).unwrap();
    let digest = fingerprint("profile-1", &input, "\"v1\"");
    assert_ne!(digest, fingerprint("profile-2", &input, "\"v1\""));
    assert_ne!(digest, fingerprint("profile-1", &input, "\"v2\""));
}
