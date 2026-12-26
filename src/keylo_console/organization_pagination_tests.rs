use super::organization_pagination::Page;

#[test]
fn pagination_validates_bounds_and_rejects_ambiguous_queries() {
    let page = Page::parse(None).unwrap();
    assert_eq!((page.number, page.size, page.offset()), (1, 20, 0));
    let page = Page::parse(Some("page=1000000&page_size=100")).unwrap();
    assert_eq!(page.offset(), 99_999_900);
    for query in [
        "page=0",
        "page=1000001",
        "page_size=0",
        "page_size=101",
        "page=1&page=2",
        "page_size=20&page_size=20",
        "unknown=1",
        "page=",
        "page=-1",
        "page=1.2",
        "page=1&unknown=",
    ] {
        assert!(Page::parse(Some(query)).is_err(), "{query}");
    }
    assert_eq!(page.pagination(0).total_pages, 0);
    assert_eq!(page.pagination(101).total_pages, 2);
}
