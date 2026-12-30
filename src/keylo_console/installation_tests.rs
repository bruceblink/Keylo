use super::installation::InstallationRequest;

fn request(name: &str, username: &str, password: &str) -> InstallationRequest {
    serde_json::from_value(serde_json::json!({
        "installation_credential": "synthetic-credential", "organization_name": name,
        "administrator": { "username": username, "password": password }
    }))
    .unwrap()
}

#[test]
fn installation_rejects_invalid_fields_before_hashing() {
    assert!(request("Example", "admin", "Valid-pass1")
        .validate()
        .is_ok());
    assert!(request("  ", "admin", "Valid-pass1").validate().is_err());
    assert!(request("Example", " admin", "Valid-pass1")
        .validate()
        .is_err());
    assert!(request("Example", "admin", "weak").validate().is_err());
    assert!(
        request("Example", "admin", &format!("A1!a{}", "x".repeat(69)))
            .validate()
            .is_err()
    );
    assert!(request(&"界".repeat(201), "admin", "Valid-pass1")
        .validate()
        .is_err());
}
