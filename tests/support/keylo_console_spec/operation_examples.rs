//! Check request and response examples against the published schemas.
use super::{matches_schema, resolve};
use serde_json::Value;

pub(super) fn check_examples(spec: &Value, operation: &Value) {
    if let Some(body) = operation.get("requestBody") {
        let content = &body["content"]["application/json"];
        assert!(
            matches_schema(spec, &content["schema"], &content["example"]),
            "invalid request example"
        );
    }
    for (status, response) in operation["responses"].as_object().expect("responses") {
        let response = resolve(spec, response);
        if let Some(content) = response.get("content") {
            if matches!(
                operation["operationId"].as_str(),
                Some("downloadOrganizationFile" | "downloadOrganizationJobResult")
            ) && status == "200"
            {
                let media = &content["application/octet-stream"];
                assert_eq!(content.as_object().unwrap().len(), 1);
                assert_eq!(media["schema"]["type"], "string");
                assert_eq!(media["schema"]["format"], "binary");
                continue;
            }
            let json = &content["application/json"];
            assert!(!json["schema"].is_null());
            if let Some(example) = json.get("example") {
                assert!(
                    matches_schema(spec, &json["schema"], example),
                    "invalid response example {example}"
                );
            }
            if let Some(examples) = json["examples"].as_object() {
                for example in examples.values() {
                    assert!(matches_schema(spec, &json["schema"], &example["value"]));
                }
            }
        }
    }
}
