use super::{fingerprint, RecoveryInput};
use crate::keylo_console::sensitive_write::Object;

#[test]
fn recovery_input_requires_an_empty_object() {
    assert!(serde_json::from_str::<Object<RecoveryInput>>("{}").is_ok());
    for input in [
        "null",
        "[]",
        "{\"task_id\":\"x\"}",
        "{\"status\":\"queued\"}",
    ] {
        assert!(
            serde_json::from_str::<Object<RecoveryInput>>(input).is_err(),
            "{input}"
        );
    }
}

#[test]
fn recovery_fingerprint_binds_target_and_version() {
    let original = fingerprint("cert-1", "\"v1\"");
    assert_eq!(original, fingerprint("cert-1", "\"v1\""));
    assert_ne!(original, fingerprint("cert-2", "\"v1\""));
    assert_ne!(original, fingerprint("cert-1", "\"v2\""));
}
