//! 核对消息收件记录的接口、字段和写入条件。

use super::{matches_schema, resolve, specification};
use serde_json::json;

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    ("/inbox/messages", "get", "listInboxMessages", "session", ""),
    (
        "/inbox/messages/{message_id}",
        "get",
        "getInboxMessage",
        "session",
        "",
    ),
    (
        "/inbox/messages/{message_id}/state",
        "put",
        "replaceInboxMessageState",
        "session",
        "",
    ),
];

#[test]
fn inbox_uses_session_and_requires_version_for_state_changes() {
    let spec = specification();
    for &(path, method, _, _, _) in OPERATIONS {
        let op = &spec["paths"][path][method];
        assert!(op.get("x-required-permission").is_none());
        if method == "put" {
            assert_eq!(op["security"], json!([{"sessionCookie":[],"csrfToken":[]}]));
            let parameters: Vec<_> = op["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| resolve(&spec, p))
                .collect();
            for name in ["Origin", "If-Match", "Idempotency-Key"] {
                assert!(parameters
                    .iter()
                    .any(|p| p["name"] == name && p["required"] == true));
            }
            assert!(!parameters.iter().any(|p| p["name"] == "X-Step-Up-Proof"));
            for status in [
                "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
            ] {
                assert!(op["responses"].get(status).is_some(), "{status}");
            }
        }
        if path != "/inbox/messages" {
            let response = resolve(&spec, &op["responses"]["200"]);
            assert_eq!(response["headers"]["ETag"]["required"], true);
            assert_eq!(
                response["headers"]["Cache-Control"]["schema"]["const"],
                "no-store"
            );
        }
    }
    let list = &spec["paths"]["/inbox/messages"]["get"];
    let params: Vec<_> = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| resolve(&spec, p)["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        params,
        ["page", "page_size", "q", "status", "scope", "starred"]
    );
}

#[test]
fn inbox_schemas_keep_recipient_data_private_and_require_complete_state() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let item = json!({"id":"inbox-1","scope":"organization","title":"通知",
        "published_at":"2026-12-27T00:00:00Z","read_at":null,"starred":false});
    assert!(matches_schema(&spec, &schemas["InboxMessage"], &item));
    let mut detail = item.clone();
    detail["body"] = json!("消息正文");
    assert!(matches_schema(
        &spec,
        &schemas["InboxMessageDetail"],
        &detail
    ));
    detail["user_id"] = json!("another-user");
    assert!(!matches_schema(
        &spec,
        &schemas["InboxMessageDetail"],
        &detail
    ));
    assert!(matches_schema(
        &spec,
        &schemas["InboxStateUpdate"],
        &json!({"read":true,"starred":false})
    ));
    for invalid in [
        json!({}),
        json!({"read":true}),
        json!({"read":1,"starred":false}),
        json!({"read":true,"starred":false,"user_id":"other"}),
    ] {
        assert!(!matches_schema(
            &spec,
            &schemas["InboxStateUpdate"],
            &invalid
        ));
    }
}
