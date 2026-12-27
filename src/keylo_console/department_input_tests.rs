use super::{DepartmentInput, DepartmentQuery, DepartmentStatus, StatusInput};

fn input(code: &str, name: &str, sort_order: i32) -> DepartmentInput {
    DepartmentInput {
        code: code.into(),
        name: name.into(),
        parent_id: None,
        sort_order,
    }
}

#[test]
fn normalize_trims_and_bounds_unicode_fields() {
    let normalized = input(" A ", " 部门 ", 0).normalize().unwrap();
    assert_eq!(normalized.code, "A");
    assert_eq!(normalized.name, "部门");
    assert!(input(&"中".repeat(64), &"文".repeat(128), i32::MAX)
        .normalize()
        .is_some());
    assert!(input(&"中".repeat(65), "名称", 0).normalize().is_none());
    assert!(input("A", &"文".repeat(129), 0).normalize().is_none());
    assert!(input(" ", "名称", 0).normalize().is_none());
    assert!(input("A\n", "名称", 0).normalize().is_none());
    assert!(input("A", "\t名称", 0).normalize().is_none());
    assert!(input("A", "名称", -1).normalize().is_none());
}

#[test]
fn input_requires_parent_and_rejects_extra_fields() {
    let valid = r#"{"code":"A","name":"Name","parent_id":null,"sort_order":0}"#;
    assert!(serde_json::from_str::<DepartmentInput>(valid).is_ok());
    for invalid in [
        r#"{"code":"A","name":"Name","sort_order":0}"#,
        r#"{"code":"A","name":"Name","parent_id":null,"sort_order":0,"status":"active"}"#,
        r#"{"code":"A","name":"Name","parent_id":null,"sort_order":-2147483649}"#,
    ] {
        assert!(serde_json::from_str::<DepartmentInput>(invalid).is_err());
    }
    assert!(serde_json::from_str::<StatusInput>(r#"{"status":"active"}"#).is_ok());
    assert!(serde_json::from_str::<StatusInput>(r#"{"status":"disabled","extra":1}"#).is_err());
    assert!(serde_json::from_str::<StatusInput>(r#"{"status":"inactive"}"#).is_err());
}

#[test]
fn query_rejects_duplicate_unknown_and_invalid_filters() {
    let query = DepartmentQuery::parse(Some(
        "page=2&page_size=50&q=%20a%25_%20&status=disabled&parent_id=p",
    ))
    .unwrap();
    assert_eq!(query.page.number, 2);
    assert_eq!(query.page.size, 50);
    assert_eq!(query.q.as_deref(), Some("a%_"));
    assert!(matches!(query.status, Some(DepartmentStatus::Disabled)));
    assert_eq!(query.parent_id.as_deref(), Some("p"));
    for invalid in [
        "q=",
        "q=a&q=b",
        "status=active&status=disabled",
        "status=inactive",
        "parent_id=",
        "parent_id=a&parent_id=b",
        "page=0",
        "page_size=101",
        "unknown=1",
    ] {
        assert!(DepartmentQuery::parse(Some(invalid)).is_err(), "{invalid}");
    }
    assert!(DepartmentQuery::parse(Some(&format!("q={}", "a".repeat(101)))).is_err());
}
