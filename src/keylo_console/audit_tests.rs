use super::*;
use serde_json::json;

fn event() -> AuditRow {
    AuditRow {
        id: "event".into(),
        organization_id: "org".into(),
        actor_id: "user".into(),
        action: "member.roles.replace".into(),
        target_type: "member".into(),
        target_id: "principal".into(),
        result: "success".into(),
        occurred_at: "2026-12-26T00:00:00Z".parse().unwrap(),
        request_id: "request".into(),
        operation_id: "0123456789abcdef".into(),
        roles_before: Some(vec!["visible".into(), "hidden".into()]),
        roles_after: Some(vec!["hidden".into()]),
        definition_before: None,
        definition_after: None,
    }
}

#[test]
fn audit_details_only_include_currently_visible_roles() {
    let visible = BTreeSet::from(["visible".to_owned()]);
    let filtered = serde_json::to_value(event().into_event(Some(&visible), true)).unwrap();
    assert_eq!(filtered["role_change"]["before"], json!(["visible"]));
    assert_eq!(filtered["role_change"]["after"], json!([]));
    assert!(!filtered.to_string().contains("hidden"));
    let hidden = serde_json::to_value(event().into_event(None, true)).unwrap();
    assert!(hidden.get("role_change").is_none());
    let failed = AuditRow {
        result: "failed".into(),
        roles_before: None,
        roles_after: None,
        ..event()
    };
    let failed = serde_json::to_value(failed.into_event(Some(&visible), true)).unwrap();
    assert!(failed.get("role_change").is_none());
}

#[test]
fn role_definition_details_require_current_target_visibility() {
    let row = || AuditRow {
        action: "role.replace".into(),
        target_type: "role".into(),
        target_id: "role".into(),
        roles_before: None,
        roles_after: None,
        definition_before: Some(vec!["old.permission".into()]),
        definition_after: Some(vec![]),
        ..event()
    };
    let visible = BTreeSet::from(["role".to_owned()]);
    let shown = serde_json::to_value(row().into_event(Some(&visible), false)).unwrap();
    assert_eq!(
        shown["role_definition_change"]["before"],
        json!(["old.permission"])
    );
    assert_eq!(shown["role_definition_change"]["after"], json!([]));
    assert!(shown.get("role_change").is_none());
    let hidden = serde_json::to_value(row().into_event(Some(&BTreeSet::new()), false)).unwrap();
    assert!(hidden.get("role_definition_change").is_none());
    let unauthorized = serde_json::to_value(row().into_event(None, false)).unwrap();
    assert!(unauthorized.get("role_definition_change").is_none());
}

#[test]
fn audit_filters_reject_duplicates_unknown_fields_and_invalid_ranges() {
    for query in [
        "page=1&page=2",
        "actor_id=",
        "actor_id=a&actor_id=b",
        "unknown=x",
        "operation_id=short",
        "actor_id=%FF",
        "request_id=%ZZ",
        "target_id=%",
        "action=approval.execute&action=approval.expire",
        "action=Approval.execute",
        "action=approval..execute",
        "action=approval.%25",
        "result=unknown",
        "result=success&result=failed",
        "from=2026-12-26",
        "to=bad",
        "from=2026-12-27T00%3A00%3A00Z&to=2026-12-26T00%3A00%3A00Z",
    ] {
        assert!(AuditFilter::parse(Some(query)).is_err(), "{query}");
    }
    let filter = AuditFilter::parse(Some(
        "page=2&page_size=3&operation_id=0123456789abcdef&actor_id=user&from=2026-12-26T00%3A00%3A00Z&action=approval.execute&result=failed",
    )).unwrap();
    assert_eq!(filter.page.number, 2);
    assert_eq!(filter.page.size, 3);
    assert_eq!(filter.actor_id.as_deref(), Some("user"));
    assert!(filter.from.is_some());
    assert_eq!(filter.action.as_deref(), Some("approval.execute"));
    assert_eq!(filter.result.as_deref(), Some("failed"));
    let long_action = format!("action=approval.{}", "x".repeat(80));
    assert!(AuditFilter::parse(Some(&long_action)).is_err());
}
