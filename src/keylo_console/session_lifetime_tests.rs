use super::SecurityPolicy;

fn policy() -> SecurityPolicy {
    SecurityPolicy {
        admin_idle_minutes: 15,
        admin_absolute_minutes: 480,
        user_idle_minutes: 30,
        user_absolute_minutes: 1440,
        version: 1,
    }
}

#[test]
fn policy_limits_and_login_snapshots() {
    let p = policy();
    assert!(p.valid());
    let (admin, admin_idle) = p.issue(100, true);
    assert_eq!(admin.idle_expires_at, 1000);
    assert_eq!(admin.absolute_expires_at, 28_900);
    assert_eq!(admin_idle, 900);
    let (user, user_idle) = p.issue(100, false);
    assert_eq!(user.idle_expires_at, 1900);
    assert_eq!(user.absolute_expires_at, 86_500);
    assert_eq!(user_idle, 1800);
}

#[test]
fn invalid_policies_are_rejected() {
    for p in [
        SecurityPolicy {
            admin_idle_minutes: 4,
            ..policy()
        },
        SecurityPolicy {
            user_idle_minutes: 121,
            ..policy()
        },
        SecurityPolicy {
            admin_absolute_minutes: 14,
            ..policy()
        },
        SecurityPolicy {
            user_absolute_minutes: 1441,
            ..policy()
        },
        SecurityPolicy {
            admin_idle_minutes: 20,
            admin_absolute_minutes: 15,
            ..policy()
        },
        SecurityPolicy {
            version: 0,
            ..policy()
        },
    ] {
        assert!(!p.valid());
    }
}
