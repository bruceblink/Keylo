use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn dictionary_deletion_requires_scoped_permission_and_version() {
    let spec = specification();
    for (path, operation, permission) in [
        (
            "/platform/dictionaries/{code}",
            "deletePlatformDictionary",
            "platform.dictionaries.delete",
        ),
        (
            "/organizations/{organization_id}/dictionaries/{code}",
            "deleteOrganizationDictionary",
            "organization.dictionaries.delete",
        ),
    ] {
        let delete = &spec["paths"][path]["delete"];
        assert_eq!(delete["operationId"], operation);
        assert_eq!(delete["x-required-permission"], permission);
        assert!(delete.get("requestBody").is_none());
        let parameters: Vec<_> = delete["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|parameter| {
                resolve(&spec, parameter)["name"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
            assert!(parameters.iter().any(|p| p == name), "{name}");
        }
        for status in [
            "200", "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
        ] {
            assert!(delete["responses"].get(status).is_some(), "{status}");
        }
        let schema =
            &resolve(&spec, &delete["responses"]["200"])["content"]["application/json"]["schema"];
        assert!(matches_schema(
            &spec,
            schema,
            &json!({"code":"example", "deleted":true})
        ));
        assert!(!matches_schema(
            &spec,
            schema,
            &json!({"code":"example", "deleted":false})
        ));
        assert!(!matches_schema(
            &spec,
            schema,
            &json!({"code":"example", "deleted":true, "items":[]})
        ));
    }
}
