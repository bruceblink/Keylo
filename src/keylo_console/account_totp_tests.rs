use super::{valid_code, valid_enrollment_id, valid_password};

#[test]
fn inputs_are_bounded_without_coercion() {
    assert!(valid_code("012345"));
    for code in ["", "12345", "1234567", "１２３４５６", "12345x"] {
        assert!(!valid_code(code));
    }
    assert!(valid_enrollment_id(&"a".repeat(43)));
    assert!(!valid_enrollment_id(&"a".repeat(42)));
    assert!(!valid_enrollment_id(&format!("{}!", "a".repeat(42))));
    assert!(valid_password("a"));
    assert!(valid_password(&"a".repeat(72)));
    assert!(!valid_password(&"a".repeat(73)));
    assert!(!valid_password(""));
}
