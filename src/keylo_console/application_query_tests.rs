use super::ApplicationQuery;

#[test]
fn application_query_accepts_only_bounded_filters_and_pages() {
    let query =
        ApplicationQuery::parse(Some("q=%20PoRt%25_%20&status=archived&page=2&page_size=3"))
            .unwrap();
    assert_eq!(query.q.as_deref(), Some("PoRt%_"));
    assert_eq!(query.status, Some("archived"));
    assert_eq!(query.page.number, 2);
    assert_eq!(query.page.size, 3);
    for input in [
        "q=",
        "q=%20",
        "q=%00",
        "q=%0Afoo",
        "q=foo%0A",
        "q=a&q=b",
        "status=deleted",
        "status=active&status=disabled",
        "page=0",
        "page_size=101",
        "page=1&page=2",
        "unknown=1",
    ] {
        assert!(ApplicationQuery::parse(Some(input)).is_err(), "{input}");
    }
    let long = format!("q={}", "界".repeat(101));
    assert!(ApplicationQuery::parse(Some(&long)).is_err());
    let maximum = format!("q={}", "界".repeat(100));
    assert!(ApplicationQuery::parse(Some(&maximum)).is_ok());
}
