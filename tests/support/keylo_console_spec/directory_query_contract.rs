//! 核对目录查询的参数、枚举和访问范围。

use super::{resolve, specification};
use serde_json::json;

#[test]
fn directory_query_contract_matches_supported_filters() {
    let spec = specification();
    for (path, statuses) in [
        (
            "/organizations/{organization_id}/members",
            Some(vec!["active", "disabled"]),
        ),
        (
            "/organizations/{organization_id}/roles",
            Some(vec!["active", "disabled"]),
        ),
        (
            "/organizations/{organization_id}/roles/{role_id}/members",
            Some(vec!["active", "disabled"]),
        ),
        ("/organizations/{organization_id}/files", None),
        (
            "/platform/announcements",
            Some(vec!["draft", "published", "withdrawn", "archived"]),
        ),
        (
            "/organizations/{organization_id}/announcements",
            Some(vec!["draft", "published", "withdrawn", "archived"]),
        ),
        ("/published-announcements", None),
        (
            "/organizations/{organization_id}/published-announcements",
            None,
        ),
        ("/platform/parameters", None),
        ("/organizations/{organization_id}/parameters", None),
    ] {
        let operation = &spec["paths"][path]["get"];
        let parameters: Vec<_> = operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| resolve(&spec, p))
            .collect();
        let names: Vec<_> = parameters
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        let mut expected = vec!["page", "page_size", "q"];
        if statuses.is_some() {
            expected.push("status");
        }
        assert_eq!(names, expected, "{path}");
        let q = &parameters[2]["schema"];
        assert_eq!(q["minLength"], 1);
        assert_eq!(q["maxLength"], 100);
        assert_eq!(q["x-no-control-characters"], true);
        assert_eq!(q["x-trim-before-validation"], true);
        if let Some(statuses) = statuses {
            assert_eq!(parameters[3]["schema"]["enum"], json!(statuses), "{path}");
        }
        assert_eq!(operation["security"], json!([{"sessionCookie": []}]));
        assert!(operation["responses"].get("400").is_some());
    }
}
