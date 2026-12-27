use super::{Query, Scope, State};

#[test]
fn query_accepts_filters_and_literal_search() {
    let query = Query::parse(Some(
        "page=2&page_size=30&q=%20%25_%20&status=unread&scope=organization&starred=false",
    ))
    .unwrap();
    assert_eq!(query.page.number, 2);
    assert_eq!(query.page.size, 30);
    assert_eq!(query.q.as_deref(), Some("%_"));
    assert_eq!(query.read, Some(false));
    assert!(query.scope == Some(Scope::Organization));
    assert_eq!(query.starred, Some(false));
}

#[test]
fn query_rejects_duplicates_unknowns_and_bad_encoding() {
    for query in [
        "q=",
        "q=%0A",
        "q=%FF",
        "q=%",
        "q=a&q=b",
        "status=unread&status=read",
        "scope=other",
        "starred=1",
        "starred=true&starred=false",
        "page=0",
        "page_size=101",
        "page=1&page=2",
        "user_id=other",
    ] {
        assert!(Query::parse(Some(query)).is_err(), "{query}");
    }
}

#[test]
fn state_requires_both_fields_and_rejects_extra_fields() {
    assert!(serde_json::from_str::<State>(r#"{"read":true,"starred":false}"#).is_ok());
    for input in [
        r#"{"read":true}"#,
        r#"{"read":null,"starred":false}"#,
        r#"{"read":true,"starred":false,"user_id":"other"}"#,
    ] {
        assert!(serde_json::from_str::<State>(input).is_err());
    }
}
