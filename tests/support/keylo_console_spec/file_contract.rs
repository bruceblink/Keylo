use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn file_operations_require_current_organization_permissions_and_bound_uploads() {
    let spec = specification();
    let base = "/organizations/{organization_id}/files";
    let upload = &spec["paths"][base]["post"];
    assert_eq!(upload["requestBody"]["x-max-request-bytes"], 1_468_000);
    assert_eq!(
        upload["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/OrganizationFileUpload"
    );
    for status in [
        "201", "400", "401", "403", "404", "409", "410", "413", "415", "428", "429", "503",
    ] {
        assert!(upload["responses"].get(status).is_some(), "{status}");
    }
    let parameters: Vec<_> = upload["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter)["name"].as_str().unwrap())
        .collect();
    for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
        assert!(parameters.contains(&name));
    }
    let download = &spec["paths"][format!("{base}/{{file_id}}/content")]["get"];
    let detail = &spec["paths"][format!("{base}/{{file_id}}")];
    assert!(
        resolve(&spec, &detail["get"]["responses"]["200"])["headers"]
            .get("ETag")
            .is_some()
    );
    let delete = &detail["delete"];
    assert_eq!(delete["operationId"], "deleteOrganizationFile");
    assert_eq!(delete["x-required-permission"], "organization.files.delete");
    assert!(delete.get("requestBody").is_none());
    for status in [
        "200", "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(delete["responses"].get(status).is_some(), "{status}");
    }
    assert_eq!(
        download["x-required-permission"],
        "organization.files.download"
    );
    assert_eq!(
        download["x-additional-permissions"],
        json!(["organization.files.read"])
    );
    let content = resolve(&spec, &download["responses"]["200"]);
    assert!(content["content"].get("application/octet-stream").is_some());
    assert_eq!(
        content["headers"]["Cache-Control"]["schema"]["const"],
        "no-store"
    );
    assert_eq!(
        content["headers"]["X-Content-Type-Options"]["schema"]["const"],
        "nosniff"
    );
    assert!(content["headers"].get("Content-Disposition").is_some());
    let role_permissions = spec["components"]["schemas"]["Role"]["properties"]["permissions"]
        ["items"]["enum"]
        .as_array()
        .unwrap();
    for permission in [
        "organization.files.read",
        "organization.files.write",
        "organization.files.download",
        "organization.files.delete",
    ] {
        assert!(role_permissions.contains(&json!(permission)));
    }
}

#[test]
fn file_schemas_expose_metadata_and_require_strict_upload_fields() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let upload = &schemas["OrganizationFileUpload"];
    let valid = json!({"name":"示例.csv", "media_type":"text/csv", "content_base64":"YSxiCg=="});
    assert!(matches_schema(&spec, upload, &valid));
    assert_eq!(upload["x-file-extension-matches-media-type"], true);
    let encoded = &upload["properties"]["content_base64"];
    assert_eq!(encoded["contentEncoding"], "base64");
    assert_eq!(
        encoded["x-decoded-byte-length"],
        json!({"min":1,"max":1048576})
    );
    assert_eq!(encoded["x-utf8-text"], true);
    let name = &schemas["OrganizationFileName"];
    assert_eq!(name["x-utf8-byte-length"]["max"], 255);
    assert_eq!(name["x-text-file-name"], true);
    for (field, value) in [
        ("name", json!("")),
        ("name", json!(" 示例.csv")),
        ("name", json!("a\nb.csv")),
        ("media_type", json!("application/octet-stream")),
        ("content_base64", json!("")),
        ("extra", json!(true)),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, upload, &invalid));
    }
    let metadata = json!({
        "id":"00000000-0000-4000-8000-000000000001", "name":"示例.csv",
        "media_type":"text/csv", "size_bytes":4, "status":"ready", "created_at":"2026-12-26T12:00:00Z"
    });
    assert!(matches_schema(
        &spec,
        &schemas["OrganizationFile"],
        &metadata
    ));
    let mut leaked = metadata;
    leaked["content_base64"] = json!("YSxiCg==");
    assert!(!matches_schema(
        &spec,
        &schemas["OrganizationFile"],
        &leaked
    ));
}
