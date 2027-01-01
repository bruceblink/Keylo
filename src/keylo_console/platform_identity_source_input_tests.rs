use super::*;

fn create() -> serde_json::Value {
    json!({"name":" Staff-Login ","display_name":" Staff ","issuer":"https://idp.example.test/",
        "client_id":"client","client_secret":"synthetic-secret",
        "redirect_uri":"https://keylo.example.test/v1/upstream/oidc/callback"})
}

#[test]
fn create_validates_binding_and_normalizes_names() {
    let parsed: CreateSource = serde_json::from_value(create()).unwrap();
    let valid = parsed.validate("https://keylo.example.test").unwrap();
    assert_eq!(valid.name, "staff-login");
    assert_eq!(valid.display_name, "Staff");
}

#[test]
fn create_rejects_unsafe_fields_and_extra_properties() {
    for (field, value) in [
        ("name", json!("a/b")),
        ("display_name", json!(" \n")),
        ("issuer", json!("http://idp.example.test")),
        ("issuer", json!("https://user:password@idp.example.test")),
        ("issuer", json!("https://idp.example.test/?query=x")),
        ("client_id", json!(" client")),
        ("client_secret", json!("[REDACTED]")),
        (
            "redirect_uri",
            json!("https://other.example.test/v1/upstream/oidc/callback"),
        ),
        ("active", json!(true)),
    ] {
        let mut value_json = create();
        value_json[field] = value;
        let parsed = serde_json::from_value::<CreateSource>(value_json);
        assert!(
            parsed
                .ok()
                .and_then(|v| v.validate("https://keylo.example.test"))
                .is_none(),
            "{field}"
        );
    }
}

#[test]
fn edit_preserves_optional_secret_and_rejects_empty_or_unknown_fields() {
    for value in [
        json!({"display_name":"Staff"}),
        json!({"display_name":"Staff","client_secret":"synthetic"}),
    ] {
        assert!(serde_json::from_value::<EditSource>(value)
            .ok()
            .and_then(EditSource::validate)
            .is_some());
    }
    for value in [
        json!({"display_name":""}),
        json!({"display_name":"Staff","client_secret":""}),
        json!({"display_name":"Staff","client_secret":null}),
        json!({"display_name":"Staff","issuer":"https://other.example.test"}),
    ] {
        assert!(serde_json::from_value::<EditSource>(value)
            .ok()
            .and_then(EditSource::validate)
            .is_none());
    }
}
