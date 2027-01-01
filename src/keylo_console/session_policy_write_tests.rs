use super::*;

fn update(
    admin_idle: i64,
    admin_absolute: i64,
    user_idle: i64,
    user_absolute: i64,
) -> PolicyUpdate {
    PolicyUpdate {
        admin_idle_minutes: admin_idle,
        admin_absolute_minutes: admin_absolute,
        user_idle_minutes: user_idle,
        user_absolute_minutes: user_absolute,
    }
}

#[test]
fn policy_boundaries_and_cross_field_limits() {
    for policy in [
        update(5, 15, 5, 15),
        update(120, 1440, 120, 1440),
        update(15, 480, 30, 1440),
    ] {
        assert!(policy.valid());
    }
    for policy in [
        update(4, 480, 30, 1440),
        update(121, 480, 30, 1440),
        update(15, 14, 30, 1440),
        update(15, 480, 30, 1441),
        update(30, 15, 30, 1440),
        update(15, 480, 31, 30),
    ] {
        assert!(!policy.valid());
    }
}

#[test]
fn version_and_request_binding_change_with_the_operation() {
    let first = update(15, 480, 30, 1440);
    let second = update(16, 480, 30, 1440);
    assert_ne!(etag(1), etag(2));
    assert_eq!(etag(1).len(), 66);
    assert_ne!(first.digest(&etag(1)), first.digest(&etag(2)));
    assert_ne!(first.digest(&etag(1)), second.digest(&etag(1)));
    assert!(serde_json::from_value::<PolicyUpdate>(json!({"admin_idle_minutes":15,
        "admin_absolute_minutes":480,"user_idle_minutes":30,"user_absolute_minutes":1440,"version":1})).is_err());
}
