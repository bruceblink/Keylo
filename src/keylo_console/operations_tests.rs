use super::*;

#[test]
fn operation_keys_follow_the_product_contract() {
    assert!(valid_operation_key("0123456789ABC_-x"));
    assert!(valid_operation_key(&"a".repeat(64)));
    for invalid in [
        "short",
        "0123456789ABC/xy",
        "0123456789ABC xy",
        "0123456789ABCéx",
    ] {
        assert!(!valid_operation_key(invalid));
    }
    assert!(!valid_operation_key(&"a".repeat(65)));
}

#[test]
fn receipt_exposes_only_the_contract_fields() {
    let completed = receipt(
        "operation-key-01",
        "completed",
        Some("member"),
        Some("event"),
        None,
    )
    .unwrap();
    assert_eq!(
        completed,
        serde_json::json!({
            "operation_id": "operation-key-01", "status": "completed",
            "resource_id": "member", "audit_event_id": "event"
        })
    );
    let error = serde_json::json!({"code":"version_conflict","message":"changed","request_id":"r"});
    let failed = receipt(
        "operation-key-01",
        "failed",
        None,
        None,
        Some(error.clone()),
    )
    .unwrap();
    assert_eq!(failed["error"], error);
    assert!(failed.get("resource_id").is_none());
    assert!(receipt("operation-key-01", "completed", None, None, None).is_err());
}
