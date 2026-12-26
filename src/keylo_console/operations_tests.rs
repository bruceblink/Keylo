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

#[test]
fn only_completed_invitation_receipts_include_delivery_status() {
    let row = |permission: &str, status: &str| OperationRow {
        operation_id: "operation-key-01".into(),
        permission: permission.into(),
        fingerprint: "a".repeat(64),
        status: status.into(),
        response_status: Some(201),
        response_body: Some(json!({"id":"inv","recipient":"private@example.com",
            "delivery_status":"failed"})),
        response_etag: None,
        resource_id: Some("inv".into()),
        audit_event_id: Some("event".into()),
        expired: false,
    };
    let invitation = row("organization.invitations.create", "completed")
        .receipt()
        .unwrap();
    assert_eq!(invitation["delivery_status"], "failed");
    assert!(invitation.get("recipient").is_none());
    assert!(row("organization.members.roles.write", "completed")
        .receipt()
        .unwrap()
        .get("delivery_status")
        .is_none());
    assert!(row("organization.invitations.create", "processing")
        .receipt()
        .unwrap()
        .get("delivery_status")
        .is_none());
}
