use super::{matches_schema, resolve, specification};

#[test]
fn installation_contract_requires_origin_and_excludes_credentials_from_results() {
    let spec = specification();
    let operation = &spec["paths"]["/installation"]["post"];
    let origin = resolve(&spec, &operation["parameters"][0]);
    assert_eq!(origin["name"], "Origin");
    assert_eq!(origin["in"], "header");
    assert_eq!(origin["required"], true);
    for status in ["201", "400", "403", "409", "429", "503"] {
        assert!(operation["responses"].get(status).is_some());
    }
    let result = &spec["components"]["schemas"]["InstallationResult"];
    assert!(!matches_schema(
        &spec,
        result,
        &serde_json::json!({
            "organization_id":"org-1", "administrator_id":"user-1", "password":"unexpected"
        })
    ));
}
