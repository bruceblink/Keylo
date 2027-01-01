use super::{DirectoryQuery, ANNOUNCEMENT_STATUSES, MEMBER_STATUSES};

#[test]
fn directory_query_accepts_literal_unicode_and_combined_filters() {
    let query = DirectoryQuery::parse(
        Some("q=%20界%25_%20&status=disabled&page=2&page_size=3"),
        MEMBER_STATUSES,
    )
    .unwrap();
    assert_eq!(query.q.as_deref(), Some("界%_"));
    assert_eq!(query.status, Some("disabled"));
    assert_eq!((query.page.number, query.page.size), (2, 3));
    let default = DirectoryQuery::parse(None, &[]).unwrap();
    assert_eq!((default.page.number, default.page.size), (1, 20));
    assert!(default.q.is_none() && default.status.is_none());
    assert!(DirectoryQuery::parse(Some("status=published"), ANNOUNCEMENT_STATUSES).is_ok());
    assert!(DirectoryQuery::parse(Some("status=active"), MEMBER_STATUSES).is_ok());
    assert!(DirectoryQuery::parse(Some("status=disabled"), MEMBER_STATUSES).is_ok());
    assert!(DirectoryQuery::parse(Some("status=draft"), &[]).is_err());
    let maximum = format!("q={}", "界".repeat(100));
    assert!(DirectoryQuery::parse(Some(&maximum), &[]).is_ok());
}

#[test]
fn directory_query_rejects_invalid_or_ambiguous_inputs() {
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
        assert!(
            DirectoryQuery::parse(Some(input), MEMBER_STATUSES).is_err(),
            "{input}"
        );
    }
    let long = format!("q={}", "界".repeat(101));
    assert!(DirectoryQuery::parse(Some(&long), &[]).is_err());
}
