use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn platform_accounts_expose_only_user_identity_class_and_status() {
    let spec = specification();
    let schema = &spec["components"]["schemas"]["PlatformAccount"];
    let account = json!({
        "id": "user-1", "name": "alice",
        "user_class": "internal_employee", "status": "active"
    });
    assert!(matches_schema(&spec, schema, &account));
    let mut customer = account.clone();
    customer["user_class"] = json!("external_customer");
    customer["status"] = json!("disabled");
    assert!(matches_schema(&spec, schema, &customer));
    let mut individual = account.clone();
    individual["user_class"] = json!("individual");
    assert!(matches_schema(&spec, schema, &individual));
    for (field, value) in [
        ("user_class", json!("service")),
        ("status", json!("invited")),
        ("email", json!("alice@example.test")),
        ("principal_id", json!("principal-1")),
        ("password_hash", json!("secret")),
    ] {
        let mut invalid = account.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, schema, &invalid), "{field}");
    }
    for field in ["id", "name", "user_class", "status"] {
        let mut invalid = account.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(!matches_schema(&spec, schema, &invalid), "{field}");
    }
}

#[test]
fn platform_account_queries_and_responses_are_explicit() {
    let spec = specification();
    let list = &spec["paths"]["/platform/accounts"]["get"];
    let detail = &spec["paths"]["/platform/accounts/{user_id}"]["get"];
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
        ["page", "page_size", "q", "status", "user_class"]
    );
    assert_eq!(parameters[2]["schema"]["x-no-control-characters"], true);
    assert_eq!(parameters[2]["schema"]["x-trim-before-validation"], true);
    assert_eq!(parameters[2]["schema"]["minLength"], 1);
    assert_eq!(parameters[2]["schema"]["maxLength"], 128);
    assert_eq!(
        parameters[3]["schema"]["enum"],
        json!(["active", "disabled"])
    );
    assert_eq!(
        parameters[4]["schema"]["enum"],
        json!(["internal_employee", "external_customer", "individual"])
    );
    assert!(detail.get("parameters").is_none());
    let path_parameter = resolve(
        &spec,
        &spec["paths"]["/platform/accounts/{user_id}"]["parameters"][0],
    );
    assert_eq!(path_parameter["name"], "user_id");
    assert_eq!(path_parameter["in"], "path");
    for operation in [list, detail] {
        for status in ["200", "400", "401", "403", "429", "503"] {
            assert!(operation["responses"].get(status).is_some(), "{status}");
        }
        assert!(operation["responses"]["200"]["content"]["application/json"]
            .get("example")
            .is_some());
    }
    assert!(detail["responses"].get("404").is_some());
}

#[test]
fn sessions_declare_the_independent_platform_account_permission() {
    let spec = specification();
    for name in ["Session", "SelectedSession"] {
        let schema =
            &spec["components"]["schemas"][name]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            schema,
            &json!("platform.accounts.read")
        ));
        assert!(!matches_schema(
            &spec,
            schema,
            &json!("organization.members.read")
        ));
    }
}
