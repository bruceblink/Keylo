use super::{matches_schema, resolve, specification};
use serde_json::json;

fn draft() -> serde_json::Value {
    json!({"title":"维护通知","body":"第一行\n第二行","audience":"all",
        "starts_at":null,"ends_at":"2026-12-27T12:00:00Z"})
}

#[test]
fn announcement_text_audience_and_time_are_bounded() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["AnnouncementWrite"];
    let valid = draft();
    assert!(matches_schema(&spec, schema, &valid));
    for (field, value) in [
        ("title", json!("")),
        ("title", json!(" 标题")),
        ("title", json!("a\nb")),
        ("title", json!("字".repeat(121))),
        ("body", json!("")),
        ("body", json!("文本 ")),
        ("body", json!("a\tb")),
        ("body", json!("字".repeat(3001))),
        ("audience", json!("everyone")),
        ("starts_at", json!("2026-12-26T12:00:00+01:00")),
        ("starts_at", json!("not-a-date")),
        ("extra", json!(true)),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, schema, &invalid), "{field}");
    }
    let mut bounds = valid.clone();
    bounds["title"] = json!("字".repeat(120));
    bounds["body"] = json!("字".repeat(3000));
    bounds["audience"] = json!("managers");
    assert!(matches_schema(&spec, schema, &bounds));
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("starts_at");
    assert!(!matches_schema(&spec, schema, &missing));
    let mut times = valid;
    times["starts_at"] = json!("2026-12-27T12:00:00Z");
    assert!(!matches_schema(&spec, schema, &times));
    times["starts_at"] = json!("2026-12-27T11:59:59Z");
    assert!(matches_schema(&spec, schema, &times));
    times["ends_at"] = json!(null);
    assert!(matches_schema(&spec, schema, &times));
    for timestamp in [
        "2026-12-27T11:59:59Z",
        "2026-12-27T11:59:59.123456Z",
        "2026-12-27T11:59:59.1+00:00",
    ] {
        times["starts_at"] = json!(timestamp);
        assert!(matches_schema(&spec, schema, &times));
    }
    for timestamp in [
        "2026-12-27T11:59:59.1234567Z",
        "2026-12-27T11:59:59+01:00",
        "2026-12-27T11:59:59-00:00",
        "2026-12-27t11:59:59Z",
        "2026-12-27 11:59:59Z",
        "2026-12-27T11:59:59z",
    ] {
        times["starts_at"] = json!(timestamp);
        assert!(!matches_schema(&spec, schema, &times));
    }
}

#[test]
fn announcement_views_and_status_updates_expose_only_expected_fields() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let reader = json!({"id":"announcement-1","scope":"platform","title":"通知",
        "body":"正文","published_at":"2026-12-26T12:00:00Z","starts_at":null,"ends_at":null});
    assert!(matches_schema(
        &spec,
        &schemas["PublishedAnnouncement"],
        &reader
    ));
    for field in ["audience", "status", "updated_at"] {
        let mut invalid = reader.clone();
        invalid[field] = json!("unexpected");
        assert!(!matches_schema(
            &spec,
            &schemas["PublishedAnnouncement"],
            &invalid
        ));
    }
    let mut manager = reader;
    manager["audience"] = json!("managers");
    manager["status"] = json!("published");
    manager["updated_at"] = json!("2026-12-26T12:00:00Z");
    assert!(matches_schema(&spec, &schemas["Announcement"], &manager));
    manager["scope"] = json!("global");
    assert!(!matches_schema(&spec, &schemas["Announcement"], &manager));
    let update = &schemas["AnnouncementStatusUpdate"];
    for status in ["draft", "published", "withdrawn", "archived"] {
        assert!(matches_schema(&spec, update, &json!({"status":status})));
    }
    for invalid in [
        json!({}),
        json!({"status":"deleted"}),
        json!({"status":"draft","title":"x"}),
    ] {
        assert!(!matches_schema(&spec, update, &invalid));
    }
    assert_eq!(
        update["x-allowed-transitions"],
        json!({
            "draft":["published","archived"], "published":["withdrawn"],
            "withdrawn":["draft","archived"], "archived":[]
        })
    );
}

#[test]
fn announcement_management_checks_permissions_and_recovery() {
    let spec = specification();
    for scope in ["platform", "organization"] {
        let base = if scope == "platform" {
            "/platform/announcements"
        } else {
            "/organizations/{organization_id}/announcements"
        };
        let detail_path = format!("{base}/{{announcement_id}}");
        let status_path = format!("{detail_path}/status");
        for (path, method, permission) in [
            (base.to_owned(), "post", "write"),
            (detail_path.clone(), "put", "write"),
            (status_path, "put", "publish"),
        ] {
            let op = &spec["paths"][&path][method];
            assert_eq!(
                op["x-required-permission"],
                format!("{scope}.announcements.{permission}")
            );
            assert_eq!(
                op["x-additional-permissions"],
                json!([format!("{scope}.announcements.read")])
            );
            let headers: Vec<_> = op["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|param| resolve(&spec, param))
                .collect();
            for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
                assert!(headers.iter().any(|param| param["name"] == name));
            }
            assert_eq!(
                headers.iter().any(|param| param["name"] == "If-Match"),
                method == "put"
            );
            let success = if method == "post" { "201" } else { "200" };
            let response = resolve(&spec, &op["responses"][success]);
            assert_eq!(response["headers"]["ETag"]["required"], true);
            assert_eq!(
                response["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/Announcement"
            );
            for code in [
                "400", "401", "403", "404", "409", "410", "428", "429", "503",
            ] {
                assert!(op["responses"].get(code).is_some(), "{path}: {code}");
            }
            if method == "put" {
                assert!(op["responses"].get("412").is_some());
            }
        }
        let get = &spec["paths"][&detail_path]["get"];
        let response = resolve(&spec, &get["responses"]["200"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            get["x-required-permission"],
            format!("{scope}.announcements.read")
        );
    }
}

#[test]
fn published_announcement_lists_are_scoped_and_do_not_return_management_fields() {
    let spec = specification();
    for path in [
        "/published-announcements",
        "/organizations/{organization_id}/published-announcements",
    ] {
        let op = &spec["paths"][path]["get"];
        assert_eq!(op["security"], json!([{"sessionCookie":[]}]));
        let query: Vec<_> = op["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|param| resolve(&spec, param)["name"].as_str().unwrap())
            .collect();
        assert_eq!(query, ["page", "page_size", "q"]);
        let response = resolve(&spec, &op["responses"]["200"]);
        assert_eq!(
            response["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/PublishedAnnouncementPage"
        );
    }
}

#[test]
fn announcement_management_examples_match_scope_and_status_requests() {
    let spec = specification();
    for scope in ["platform", "organization"] {
        let base = if scope == "platform" {
            "/platform/announcements"
        } else {
            "/organizations/{organization_id}/announcements"
        };
        let detail = format!("{base}/{{announcement_id}}");
        let status = format!("{detail}/status");
        for (path, method, code, expected_status) in [
            (base, "post", "201", "draft"),
            (detail.as_str(), "get", "200", "draft"),
            (detail.as_str(), "put", "200", "draft"),
            (status.as_str(), "put", "200", "published"),
        ] {
            let op = &spec["paths"][path][method];
            let response = resolve(&spec, &op["responses"][code]);
            let example = &response["content"]["application/json"]["example"];
            assert_eq!(example["scope"], scope, "{path}");
            assert_eq!(example["status"], expected_status, "{path}");
            assert_eq!(
                example["published_at"].is_null(),
                expected_status == "draft"
            );
            if path == status {
                let request = &op["requestBody"]["content"]["application/json"]["example"];
                assert_eq!(request["status"], example["status"]);
            }
        }
    }
}
