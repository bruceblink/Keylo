use super::valid_proof;

#[test]
fn rebind_requires_exactly_one_well_formed_proof() {
    let recovery = "01234567-89abcdef-01234567-89abcdef";
    assert!(valid_proof(Some("123456"), None));
    assert!(valid_proof(None, Some(recovery)));
    assert!(!valid_proof(None, None));
    assert!(!valid_proof(Some("123456"), Some(recovery)));
    assert!(!valid_proof(Some("１２３４５６"), None));
    assert!(!valid_proof(None, Some("short")));
}
