//! 核对个人页面标签的会话范围、写入保护和数据结构。

use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn workspace_tabs_use_session_and_require_a_strong_version() {
    let spec = specification();
    let path = &spec["paths"]["/account/workspace-tabs"];
    for method in ["get", "put"] {
        let operation = &path[method];
        assert_eq!(operation["x-access-scope"], "session");
        assert!(operation.get("x-required-permission").is_none());
        let response = resolve(&spec, &operation["responses"]["200"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            response["headers"]["Cache-Control"]["schema"]["const"],
            "no-store"
        );
    }
    let put = &path["put"];
    let parameters: Vec<_> = put["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter))
        .collect();
    for name in ["Origin", "If-Match", "Idempotency-Key"] {
        assert!(parameters
            .iter()
            .any(|p| p["name"] == name && p["required"] == true));
    }
    assert!(!parameters.iter().any(|p| p["name"] == "X-Step-Up-Proof"));
    for status in [
        "400", "401", "403", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(put["responses"].get(status).is_some());
    }
}

#[test]
fn workspace_tabs_only_accept_static_page_paths() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["MyWorkspaceTabs"];
    for value in [
        json!({"tabs":[]}),
        json!({"tabs":[{"path":"/inbox","pinned":true},{"path":"/setup/account","pinned":false}]}),
        json!({"tabs":[{"path":"/dictionaries/jobs","pinned":true},{"path":"/audit/platform","pinned":false}]}),
    ] {
        assert!(matches_schema(&spec, schema, &value));
    }
    for value in [
        json!({}),
        json!({"tabs":[{"path":"/inbox?token=secret","pinned":true}]}),
        json!({"tabs":[{"path":"/setup/admin","pinned":true}]}),
        json!({"tabs":[{"path":"/dashboard","pinned":true}]}),
        json!({"tabs":[{"path":"/organization/dictionary-jobs","pinned":true}]}),
        json!({"tabs":[{"path":"https://example.test","pinned":true}]}),
        json!({"tabs":[{"path":"/inbox"}]}),
        json!({"tabs":[{"path":"/inbox","pinned":true},{"path":"/inbox","pinned":false}]}),
        json!({"tabs":[{"path":"/inbox","pinned":true,"user_id":"other"}]}),
        json!({"tabs":[],"user_id":"other"}),
        json!({"tabs":vec![json!({"path":"/inbox","pinned":true});25]}),
    ] {
        assert!(!matches_schema(&spec, schema, &value));
    }
}
