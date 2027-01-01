use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn invitation_history_documents_own_scope_filters_and_safe_fields() {
    let spec = specification();
    let operation = &spec["paths"]["/organizations/{organization_id}/invitations"]["get"];
    assert_eq!(operation["operationId"], "listOrganizationInvitations");
    assert_eq!(
        operation["x-required-permission"],
        "organization.invitations.create"
    );
    for code in ["200", "400", "401", "403", "404", "429", "503"] {
        assert!(operation["responses"].get(code).is_some());
    }
    let parameters: Vec<_> = operation["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter)["name"].as_str().unwrap())
        .collect();
    assert_eq!(parameters, ["page", "page_size", "q", "status"]);
    let schema = &spec["components"]["schemas"]["InvitationHistoryItem"];
    let item = json!({"id":"inv-1", "recipient":"member@example.test", "status":"sent",
        "created_at":"2026-12-27T12:00:00Z", "expires_at":"2026-12-28T12:00:00Z"});
    assert!(matches_schema(&spec, schema, &item));
    for (field, value) in [
        ("credential_hash", json!("secret")),
        ("created_by", json!("user")),
        ("invitation_credential", json!("secret")),
        ("status", json!("unknown")),
    ] {
        let mut invalid = item.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, schema, &invalid));
    }
    let page =
        json!({"items":[item], "pagination":{"page":1,"page_size":20,"total":1,"total_pages":1}});
    assert!(matches_schema(
        &spec,
        &spec["components"]["schemas"]["InvitationHistoryPage"],
        &page
    ));
}

#[test]
fn invitation_writes_require_browser_state_and_document_failure_modes() {
    let spec = specification();
    for (path, statuses, headers) in [
        (
            "/organizations/{organization_id}/invitations",
            vec![
                "201", "400", "401", "403", "404", "409", "410", "428", "429", "503",
            ],
            vec!["Origin", "Idempotency-Key", "X-Step-Up-Proof"],
        ),
        (
            "/invitations/accept",
            vec!["201", "400", "403", "409", "429", "503"],
            vec!["Origin"],
        ),
    ] {
        let operation = &spec["paths"][path]["post"];
        let parameters = operation["parameters"].as_array().unwrap();
        for name in headers {
            let parameter = parameters
                .iter()
                .map(|p| resolve(&spec, p))
                .find(|p| p["name"] == name)
                .expect("header definition");
            assert_eq!(parameter["in"], "header");
            assert_eq!(parameter["required"], name != "X-Step-Up-Proof");
        }
        for status in statuses {
            assert!(
                operation["responses"].get(status).is_some(),
                "{path}: {status}"
            );
        }
    }
    let invalid = &spec["components"]["responses"]["InvalidInvitation"];
    assert_eq!(
        invalid["content"]["application/json"]["example"]["code"],
        "invitation_unavailable"
    );
}

#[test]
fn invitation_results_do_not_expose_credentials_or_receipt_recipients() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let invitation = json!({"id":"inv-1", "recipient":"member@example.test", "expires_at":"2026-12-27T12:00:00Z", "delivery_status":"failed"});
    assert!(matches_schema(&spec, &schemas["Invitation"], &invitation));
    let mut leaked = invitation;
    leaked["invitation_credential"] = json!("secret");
    assert!(!matches_schema(&spec, &schemas["Invitation"], &leaked));
    let accepted =
        json!({"organization_id":"org-1", "member_id":"principal-1", "user_id":"user-1"});
    assert!(matches_schema(
        &spec,
        &schemas["AcceptedInvitation"],
        &accepted
    ));
    let receipt = json!({"operation_id":"0123456789abcdef", "status":"completed", "resource_id":"inv-1", "audit_event_id":"event-1", "delivery_status":"sent"});
    assert!(matches_schema(&spec, &schemas["Operation"], &receipt));
    for (field, value) in [
        ("recipient", json!("member@example.test")),
        ("invitation_credential", json!("secret")),
        ("delivery_status", json!("unknown")),
    ] {
        let mut invalid = receipt.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, &schemas["Operation"], &invalid));
    }
}
