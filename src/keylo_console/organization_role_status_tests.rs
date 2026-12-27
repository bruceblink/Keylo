use super::{RoleStatus, StatusInput, StatusRequest};
use serde_json::json;

#[test]
fn status_request_accepts_only_explicit_supported_values() {
    assert!(serde_json::from_value::<StatusRequest>(json!({"status": "active"})).is_ok());
    assert!(serde_json::from_value::<StatusRequest>(json!({"status": "disabled"})).is_ok());
    for invalid in [
        json!({}),
        json!({"status": "enabled"}),
        json!({"status": null}),
        json!({"status": "disabled", "name": "changed"}),
    ] {
        assert!(serde_json::from_value::<StatusRequest>(invalid).is_err());
    }
}

#[test]
fn status_proof_binds_organization_role_version_and_direction() {
    let input = StatusInput {
        org: "org",
        role: "role",
        status: RoleStatus::Disabled,
        version: "\"version\"",
        operation: "operation",
        request_id: "request",
        proof: None,
    };
    let fingerprint = input.fingerprint();
    assert_eq!(fingerprint, input.fingerprint());
    let enabled = StatusInput {
        status: RoleStatus::Active,
        ..input
    };
    assert_ne!(fingerprint, enabled.fingerprint());
    let other_role = StatusInput {
        role: "other",
        ..enabled
    };
    assert_ne!(
        other_role.fingerprint(),
        StatusInput {
            role: "role",
            ..other_role
        }
        .fingerprint()
    );
    let other_org = StatusInput {
        org: "other",
        ..other_role
    };
    assert_ne!(
        other_org.fingerprint(),
        StatusInput {
            org: "org",
            ..other_org
        }
        .fingerprint()
    );
    let other_version = StatusInput {
        version: "\"next\"",
        ..other_org
    };
    assert_ne!(
        other_version.fingerprint(),
        StatusInput {
            version: "\"version\"",
            ..other_version
        }
        .fingerprint()
    );
}
