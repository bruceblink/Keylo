use super::{ParameterKey, ParameterState};
use serde_json::json;

#[test]
fn disabled_override_is_retained_but_not_effective() {
    let mut state = ParameterState {
        key: ParameterKey::AnnouncementLimit,
        default_value: json!(5),
        overridable: false,
        platform_version: 2,
        organization_value: Some(json!(8)),
        organization_version: 3,
    };
    let view = state.view();
    assert_eq!(view.value, json!(5));
    assert!(!view.overridden);
    state.overridable = true;
    let view = state.view();
    assert_eq!(view.value, json!(8));
    assert_eq!(view.default_value, json!(5));
    assert!(view.overridden);
}

#[test]
fn etag_changes_with_scope_and_both_versions() {
    let mut state = ParameterState {
        key: ParameterKey::ShowActivity,
        default_value: json!(true),
        overridable: true,
        platform_version: 1,
        organization_value: None,
        organization_version: 0,
    };
    let original = state.etag(Some("org-1"));
    assert_ne!(original, state.etag(None));
    assert_ne!(original, state.etag(Some("org-2")));
    state.platform_version += 1;
    assert_ne!(original, state.etag(Some("org-1")));
    let platform_changed = state.etag(Some("org-1"));
    state.organization_version += 1;
    assert_ne!(platform_changed, state.etag(Some("org-1")));
}
