use super::PlatformAccount;
use serde_json::json;

fn account(version: i64) -> PlatformAccount {
    PlatformAccount {
        id: "user-1".into(),
        name: "Alice".into(),
        user_class: "internal_employee".into(),
        status: "active".into(),
        browser_auth_version: version,
    }
}

#[test]
fn etag_covers_auth_version_and_all_public_fields() {
    let original = account(1).etag();
    assert_eq!(original, account(1).etag());
    assert_ne!(original, account(3).etag());
    for field in ["id", "name", "user_class", "status"] {
        let mut changed = account(1);
        match field {
            "id" => changed.id = "user-2".into(),
            "name" => changed.name = "Bob".into(),
            "user_class" => changed.user_class = "external_customer".into(),
            "status" => changed.status = "disabled".into(),
            _ => unreachable!(),
        }
        assert_ne!(original, changed.etag(), "{field}");
    }
}

#[test]
fn auth_version_is_never_exposed() {
    assert_eq!(
        serde_json::to_value(account(2)).unwrap(),
        json!({"id":"user-1","name":"Alice","user_class":"internal_employee","status":"active"})
    );
}
