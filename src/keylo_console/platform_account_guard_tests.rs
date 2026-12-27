use super::removes_last;

#[test]
fn only_the_last_eligible_target_is_protected() {
    let one = vec!["principal-1".to_owned()];
    let two = vec!["principal-1".to_owned(), "principal-2".to_owned()];
    assert!(removes_last(&one, "principal-1"));
    assert!(!removes_last(&one, "other"));
    assert!(!removes_last(&two, "principal-1"));
    assert!(!removes_last(&[], "principal-1"));
}
