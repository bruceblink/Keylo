use super::LoginPolicy;

#[test]
fn password_login_uses_the_same_factor_requirements_as_the_console() {
    let normal = LoginPolicy {
        require_admin_mfa: false,
        totp_available: false,
    };
    assert!(normal.allows(false, false, false));
    assert!(normal.allows(false, false, true));
    assert!(!normal.allows(false, true, false));
    assert!(!normal.allows(true, false, false));
    let required = LoginPolicy {
        require_admin_mfa: true,
        totp_available: true,
    };
    assert!(!required.allows(false, false, true));
    assert!(!required.allows(false, true, false));
    assert!(required.allows(false, false, false));
    assert!(required.allows(true, false, true));
    assert!(required.allows(true, true, false));
}
