use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn platform_identity_source_list_is_strict_and_exposes_its_permission() {
    let spec = specification();
    let list = &spec["paths"]["/platform/identity-sources"]["get"];
    let parameters: Vec<_> = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| resolve(&spec, parameter))
        .collect();
    assert_eq!(
        parameters
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["page", "page_size", "q", "status"]
    );
    assert_eq!(parameters[2]["schema"]["maxLength"], 128);
    assert_eq!(parameters[2]["schema"]["x-no-control-characters"], true);
    assert_eq!(
        parameters[3]["schema"]["enum"],
        json!(["active", "disabled"])
    );
    for status in ["200", "400", "401", "403", "404", "429", "503"] {
        assert!(list["responses"].get(status).is_some(), "{status}");
    }
    let payload = &list["responses"]["200"]["content"]["application/json"];
    let mut example = payload["example"].clone();
    assert!(matches_schema(&spec, &payload["schema"], &example));
    for field in ["config", "claim_mapping", "issuer", "organization_id"] {
        example["items"][0][field] = json!("internal");
        assert!(!matches_schema(&spec, &payload["schema"], &example));
        example["items"][0].as_object_mut().unwrap().remove(field);
    }
    for source_type in ["local_password", "oauth2", "oidc_upstream", "ldap"] {
        example["items"][0]["source_type"] = json!(source_type);
        assert!(matches_schema(&spec, &payload["schema"], &example));
    }
    example["items"][0]["source_type"] = json!("auth0");
    assert!(!matches_schema(&spec, &payload["schema"], &example));
    for session in ["Session", "SelectedSession"] {
        let permission =
            &spec["components"]["schemas"][session]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permission,
            &json!("platform.identity_sources.read")
        ));
    }
}
