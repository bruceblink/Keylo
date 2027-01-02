//! K31-03U: reading a user class does not imply platform role eligibility.
use keylo::db::ensure_user_can_receive_platform_role;
use keylo::models::{
    ORDINARY_USER_ROLE_ID, ORDINARY_USER_ROLE_NAME, ROLE_SCOPE_PLATFORM,
    USER_CLASS_EXTERNAL_CUSTOMER, USER_CLASS_INDIVIDUAL, USER_CLASS_INTERNAL_EMPLOYEE,
};

#[test]
fn only_managed_accounts_can_receive_the_legacy_default_role() {
    let assign = |class| {
        ensure_user_can_receive_platform_role(
            ORDINARY_USER_ROLE_ID,
            ORDINARY_USER_ROLE_NAME,
            "user",
            ROLE_SCOPE_PLATFORM,
            class,
        )
    };
    for class in [USER_CLASS_EXTERNAL_CUSTOMER, USER_CLASS_INTERNAL_EMPLOYEE] {
        assert!(assign(class).is_ok());
    }
    for class in [USER_CLASS_INDIVIDUAL, "unrecognized", ""] {
        assert!(assign(class).is_err(), "unexpected default for {class:?}");
    }
}

#[test]
fn platform_staff_role_still_requires_an_internal_account() {
    let assign = |class| {
        ensure_user_can_receive_platform_role(
            "staff-role",
            "staff",
            "user",
            ROLE_SCOPE_PLATFORM,
            class,
        )
    };
    assert!(assign(USER_CLASS_INTERNAL_EMPLOYEE).is_ok());
    for class in [
        USER_CLASS_EXTERNAL_CUSTOMER,
        USER_CLASS_INDIVIDUAL,
        "unknown",
    ] {
        assert!(assign(class).is_err());
    }
}
