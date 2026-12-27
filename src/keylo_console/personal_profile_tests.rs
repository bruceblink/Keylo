use super::{Profile, ProfileUpdate};
use chrono::{TimeZone, Utc};

#[test]
fn display_name_requires_an_explicit_nullable_field() {
    for value in [
        r#"{}"#,
        r#"{"display_name":42}"#,
        r#"{"display_name":null,"user_id":"other"}"#,
    ] {
        assert!(serde_json::from_str::<ProfileUpdate>(value).is_err());
    }
    let value: ProfileUpdate = serde_json::from_str(r#"{"display_name":null}"#).unwrap();
    assert!(value.normalize().unwrap().display_name.is_none());
}

#[test]
fn display_name_is_trimmed_and_bounded_in_unicode_scalars() {
    let input = |name: &str| {
        ProfileUpdate {
            display_name: Some(name.to_owned()),
        }
        .normalize()
    };
    assert_eq!(
        input("  昵称  ").unwrap().display_name.as_deref(),
        Some("昵称")
    );
    assert!(input(&"名".repeat(100)).is_some());
    assert!(input(&"名".repeat(101)).is_none());
    assert!(input("   ").is_none());
    assert!(input("\n名称").is_none());
}

#[test]
fn version_changes_even_when_the_display_name_returns_to_its_original_value() {
    let mut profile = Profile {
        user_id: "user".into(),
        username: "login".into(),
        display_name: None,
        email_verified: true,
        totp_enabled: false,
        passkey_enabled: false,
        created_at: Utc.timestamp_opt(0, 0).unwrap(),
        profile_version: 1,
        browser_auth_version: 1,
    };
    let first = profile.etag();
    profile.profile_version += 2;
    assert_ne!(first, profile.etag());
    let second = profile.etag();
    profile.browser_auth_version += 2;
    assert_ne!(second, profile.etag());
}
