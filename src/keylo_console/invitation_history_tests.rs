use super::Filters;

#[test]
fn invitation_filters_accept_bounded_literal_search_and_status() {
    let filters = Filters::parse(Some("page=2&page_size=3&q=a%25_%40Example&status=sent")).unwrap();
    assert_eq!(filters.page.offset(), 3);
    assert_eq!(filters.q.as_deref(), Some("a%_@Example"));
    assert_eq!(filters.status, Some("sent"));
    for status in [
        "pending",
        "sent",
        "accepted",
        "invalidated",
        "expired",
        "failed",
    ] {
        assert_eq!(
            Filters::parse(Some(&format!("status={status}")))
                .unwrap()
                .status,
            Some(status)
        );
    }
    let defaults = Filters::parse(None).unwrap();
    assert_eq!((defaults.page.number, defaults.page.size), (1, 20));
    assert!(Filters::parse(Some(&format!("q={}", "a".repeat(254)))).is_ok());
}

#[test]
fn invitation_filters_reject_invalid_or_ambiguous_values() {
    for query in [
        "q=",
        "q=%00",
        "q=%0A",
        "q=a&q=b",
        "status=",
        "status=unknown",
        "status=sent&status=failed",
        "page=0",
        "page_size=101",
        "page=1&page=1",
        "unknown=1",
        "q=a&other=b",
    ] {
        assert!(Filters::parse(Some(query)).is_err(), "{query}");
    }
    assert!(Filters::parse(Some(&format!("q={}", "a".repeat(255)))).is_err());
    assert!(Filters::parse(Some(&format!("q={}", "用".repeat(85)))).is_err());
}
