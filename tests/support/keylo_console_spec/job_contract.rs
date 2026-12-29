use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn job_catalog_exposes_only_the_registered_kinds_and_retention() {
    let spec = specification();
    let operation = &spec["paths"]["/organizations/{organization_id}/jobs/catalog"]["get"];
    assert_eq!(operation["security"], json!([{"sessionCookie": []}]));
    assert_eq!(
        operation["x-required-permissions-by-kind"],
        json!({
            "dictionary_csv_export": ["organization.dictionaries.export"],
            "dictionary_csv_import": ["organization.dictionaries.import"]
        })
    );
    let content = &operation["responses"]["200"]["content"]["application/json"];
    let schema = &content["schema"];
    let example = &content["example"];
    assert!(matches_schema(&spec, schema, example));
    let mut invalid = example.clone();
    invalid["script"] = json!("unsupported");
    assert!(!matches_schema(&spec, schema, &invalid));
    invalid = example.clone();
    invalid["dictionary_csv_import"]["result_retention"] = json!("manual_cleanup");
    assert!(!matches_schema(&spec, schema, &invalid));
}

#[test]
fn deleting_a_job_result_requires_owner_permissions_and_a_version() {
    let spec = specification();
    let base = "/organizations/{organization_id}/jobs/{job_id}";
    let detail = &spec["paths"][base]["get"];
    let detail_response = resolve(&spec, &detail["responses"]["200"]);
    assert_eq!(detail_response["headers"]["ETag"]["required"], true);
    assert_eq!(
        detail_response["headers"]["ETag"]["schema"]["pattern"],
        r#"^"[0-9a-f]{64}"$"#
    );
    let result = &spec["paths"][format!("{base}/result")];
    let delete = &result["delete"];
    assert_eq!(delete["operationId"], "deleteOrganizationJobResult");
    assert_eq!(delete["x-access-scope"], "organization");
    assert_eq!(
        delete["x-required-permission"],
        "organization.dictionary_job_results.delete"
    );
    assert_eq!(
        delete["x-additional-permissions"],
        json!([
            "organization.dictionaries.export",
            "organization.dictionaries.read"
        ])
    );
    assert!(delete.get("requestBody").is_none());
    let headers: Vec<_> = delete["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter)["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        headers,
        ["Origin", "Idempotency-Key", "If-Match", "X-Step-Up-Proof"]
    );
    for status in [
        "200", "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(delete["responses"].get(status).is_some(), "{status}");
    }
    let removed = resolve(&spec, &result["get"]["responses"]["410"]);
    assert_eq!(
        removed["content"]["application/json"]["example"]["code"],
        "job_result_removed"
    );
    assert_eq!(
        delete["responses"]["410"],
        result["get"]["responses"]["410"]
    );
    let response = resolve(&spec, &delete["responses"]["200"]);
    let schema = &response["content"]["application/json"]["schema"];
    let receipt = json!({"id":"00000000-0000-4000-8000-000000000001","result_deleted_at":"2026-12-26T12:00:00Z"});
    assert!(matches_schema(&spec, schema, &receipt));
    let mut leaked = receipt;
    leaked["content"] = json!("CSV");
    assert!(!matches_schema(&spec, schema, &leaked));
    let job = &spec["components"]["schemas"]["OrganizationJob"];
    assert_eq!(
        job["properties"]["result_deleted_at"]["$ref"],
        "#/components/schemas/UtcTimestamp"
    );
    assert!(!job["required"]
        .as_array()
        .unwrap()
        .contains(&json!("result_deleted_at")));
    assert!(job["allOf"].as_array().unwrap().iter().any(|rule| {
        rule["if"]["required"] == json!(["result_deleted_at"])
            && rule["then"]["properties"]["kind"]["const"] == "dictionary_csv_export"
            && rule["then"]["properties"]["status"]["const"] == "succeeded"
    }));
    for name in ["OrganizationPermission", "DelegableOrganizationPermission"] {
        let permissions = spec["components"]["schemas"][name]["enum"]
            .as_array()
            .unwrap();
        assert!(permissions.contains(&json!("organization.dictionary_job_results.delete")));
    }
}

#[test]
fn job_routes_require_owner_scope_permissions_and_write_headers() {
    let spec = specification();
    let paths = &spec["paths"];
    let base = "/organizations/{organization_id}/jobs";
    let create = &paths[base]["post"];
    let list = &paths[base]["get"];
    let cancel = &paths[format!("{base}/{{job_id}}/cancellation")]["post"];
    let result = &paths[format!("{base}/{{job_id}}/result")]["get"];
    for operation in [
        &paths[base]["get"],
        create,
        &paths[format!("{base}/{{job_id}}")]["get"],
        cancel,
        result,
    ] {
        if operation["operationId"] == "downloadOrganizationJobResult" {
            assert_eq!(
                operation["x-required-permission"],
                "organization.dictionaries.export"
            );
        } else {
            if operation["operationId"] == "createOrganizationJob" {
                assert!(
                    operation["x-required-permissions-by-kind"]["dictionary_csv_export"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("organization.dictionaries.export"))
                );
                assert!(
                    operation["x-required-permissions-by-kind"]["dictionary_csv_import"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("organization.dictionaries.import"))
                );
            } else {
                assert_eq!(
                    operation["x-required-permissions-by-kind"]["dictionary_csv_export"],
                    json!(["organization.dictionaries.export"])
                );
                assert_eq!(
                    operation["x-required-permissions-by-kind"]["dictionary_csv_import"],
                    json!(["organization.dictionaries.import"])
                );
            }
        }
        assert_eq!(operation["x-access-scope"], "organization");
    }
    assert_eq!(
        result["x-additional-permissions"],
        json!(["organization.dictionaries.read"])
    );
    let list_parameters: Vec<_> = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter))
        .collect();
    let search = list_parameters
        .iter()
        .find(|parameter| parameter["name"] == "q")
        .unwrap();
    assert_eq!(search["in"], "query");
    assert_eq!(search["schema"]["minLength"], 1);
    assert_eq!(search["schema"]["maxLength"], 48);
    for (name, expected) in [
        (
            "kind",
            json!(["dictionary_csv_export", "dictionary_csv_import"]),
        ),
        (
            "status",
            json!(["queued", "running", "succeeded", "failed", "cancelled"]),
        ),
    ] {
        let parameter = list_parameters
            .iter()
            .find(|parameter| parameter["name"] == name)
            .unwrap();
        assert_eq!(parameter["schema"]["enum"], expected);
    }
    assert!(list["responses"].get("400").is_some());
    assert_eq!(
        create["x-required-permissions-by-kind"]["dictionary_csv_import"],
        json!([
            "organization.dictionaries.import",
            "organization.dictionaries.read",
            "organization.dictionaries.write",
            "organization.files.read",
            "organization.files.download"
        ])
    );
    assert_eq!(
        create["x-required-permissions-by-kind"]["dictionary_csv_export"],
        json!([
            "organization.dictionaries.export",
            "organization.dictionaries.read"
        ])
    );
    let headers = |operation: &serde_json::Value| -> Vec<String> {
        operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|parameter| {
                resolve(&spec, parameter)["name"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    let create_headers = headers(create);
    for name in ["Origin", "Idempotency-Key", "If-Match", "X-Step-Up-Proof"] {
        assert!(create_headers.iter().any(|header| header == name));
    }
    let cancel_headers = headers(cancel);
    assert!(cancel_headers
        .iter()
        .any(|header| header == "Idempotency-Key"));
    assert!(!cancel_headers.iter().any(|header| header == "If-Match"));
    for status in ["202", "409", "410", "412", "428"] {
        assert!(create["responses"].get(status).is_some());
    }
    assert!(cancel["responses"].get("409").is_some());
    let content = resolve(&spec, &result["responses"]["200"]);
    assert_eq!(
        content["content"]["application/octet-stream"]["schema"]["format"],
        "binary"
    );
    assert_eq!(
        content["headers"]["Cache-Control"]["schema"]["const"],
        "no-store"
    );
    assert_eq!(
        content["headers"]["X-Content-Type-Options"]["schema"]["const"],
        "nosniff"
    );
    assert!(content["headers"].get("Content-Disposition").is_some());
}

#[test]
fn job_schemas_reject_extra_fields_and_bound_attempts() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let create = &schemas["OrganizationJobCreate"];
    let request = json!({"kind":"dictionary_csv_export","dictionary_code":"ticket_type"});
    assert!(matches_schema(&spec, create, &request));
    for (field, value) in [
        ("kind", json!("other")),
        ("dictionary_code", json!("Bad")),
        ("extra", json!(true)),
    ] {
        let mut invalid = request.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, create, &invalid));
    }
    let cancel = &schemas["OrganizationJobCancellation"];
    assert!(matches_schema(&spec, cancel, &json!({})));
    assert!(!matches_schema(
        &spec,
        cancel,
        &json!({"status":"cancelled"})
    ));
    let job = json!({
        "id":"00000000-0000-4000-8000-000000000001", "kind":"dictionary_csv_export",
        "dictionary_code":"ticket_type", "status":"queued", "attempt_count":0,
        "created_at":"2026-12-26T12:00:00Z", "updated_at":"2026-12-26T12:00:00Z"
    });
    assert!(matches_schema(&spec, &schemas["OrganizationJob"], &job));
    let mut invalid = job.clone();
    invalid["attempt_count"] = json!(4);
    assert!(!matches_schema(
        &spec,
        &schemas["OrganizationJob"],
        &invalid
    ));
    let mut leaked = job;
    leaked["content_base64"] = json!("YSxiCg==");
    assert!(!matches_schema(&spec, &schemas["OrganizationJob"], &leaked));
    let permissions = &schemas["Role"]["properties"]["permissions"]["items"]["enum"];
    assert!(permissions
        .as_array()
        .unwrap()
        .contains(&json!("organization.dictionaries.export")));
    assert!(permissions
        .as_array()
        .unwrap()
        .contains(&json!("organization.dictionaries.import")));
}

#[test]
fn import_preview_and_confirmation_require_exact_inputs() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let preview = &spec["paths"]["/organizations/{organization_id}/jobs/import-preview"]["post"];
    assert_eq!(
        preview["operationId"],
        "previewOrganizationDictionaryImport"
    );
    assert_eq!(
        preview["x-required-permission"],
        "organization.dictionaries.import"
    );
    assert_eq!(
        preview["x-additional-permissions"],
        json!([
            "organization.dictionaries.read",
            "organization.dictionaries.write",
            "organization.files.read",
            "organization.files.download"
        ])
    );
    let headers: Vec<_> = preview["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|header| resolve(&spec, header)["name"].as_str().unwrap())
        .collect();
    assert_eq!(headers, ["Origin", "If-Match"]);
    for status in ["200", "400", "401", "403", "404", "412", "422", "428"] {
        assert!(preview["responses"].get(status).is_some(), "{status}");
    }
    let file = "00000000-0000-4000-8000-000000000001";
    let request = json!({"file_id":file,"dictionary_code":"ticket_type"});
    let preview_schema = &schemas["OrganizationDictionaryImportPreviewRequest"];
    assert!(matches_schema(&spec, preview_schema, &request));
    let mut invalid = request.clone();
    invalid["confirmed"] = json!(true);
    assert!(!matches_schema(&spec, preview_schema, &invalid));
    let create = &schemas["OrganizationJobCreate"];
    let confirmed = json!({"kind":"dictionary_csv_import","dictionary_code":"ticket_type",
        "file_id":file,"confirmed":true});
    assert!(matches_schema(&spec, create, &confirmed));
    let mut invalid = confirmed.clone();
    invalid["confirmed"] = json!(false);
    assert!(!matches_schema(&spec, create, &invalid));
    let mut invalid = confirmed;
    invalid.as_object_mut().unwrap().remove("file_id");
    assert!(!matches_schema(&spec, create, &invalid));
    let summary = &schemas["OrganizationDictionaryImportSummary"];
    assert!(!matches_schema(
        &spec,
        summary,
        &json!({
            "name":"Name","enabled":true,"is_public":false,"item_count":101
        })
    ));
}
