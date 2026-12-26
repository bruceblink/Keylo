use super::{OrganizationParameterUpdate, ParameterKey, PlatformParameterUpdate};
use serde_json::json;

#[test]
fn catalog_accepts_only_the_declared_json_types_and_ranges() {
    let welcome = ParameterKey::parse("workbench.welcome_message").unwrap();
    assert!(welcome.valid(&json!("")));
    assert!(welcome.valid(&json!("界".repeat(120))));
    for value in [
        json!("界".repeat(121)),
        json!(" leading"),
        json!("trailing "),
        json!("a\nb"),
        json!(1),
        json!(null),
    ] {
        assert!(!welcome.valid(&value));
    }
    let limit = ParameterKey::parse("workbench.announcement_limit").unwrap();
    assert!(limit.valid(&json!(1)) && limit.valid(&json!(10)));
    for value in [json!(0), json!(11), json!(1.0), json!("5"), json!(true)] {
        assert!(!limit.valid(&value));
    }
    let activity = ParameterKey::parse("workbench.show_activity").unwrap();
    assert!(activity.valid(&json!(true)) && activity.valid(&json!(false)));
    assert!(!activity.valid(&json!(1)));
    assert!(ParameterKey::parse("security.password").is_none());
}

#[test]
fn updates_require_all_fields_and_reject_unknown_fields() {
    assert!(serde_json::from_value::<PlatformParameterUpdate>(
        json!({"value": true, "overridable": true})
    )
    .is_ok());
    for body in [
        json!({}),
        json!({"value": true}),
        json!({"overridable": true}),
        json!({"value": true, "overridable": true, "extra": 1}),
    ] {
        assert!(serde_json::from_value::<PlatformParameterUpdate>(body).is_err());
    }
    assert!(serde_json::from_value::<OrganizationParameterUpdate>(json!({"value": null})).is_ok());
    assert!(serde_json::from_value::<OrganizationParameterUpdate>(json!({})).is_err());
    assert!(serde_json::from_value::<OrganizationParameterUpdate>(
        json!({"value": null, "overridable": true})
    )
    .is_err());
}
