use super::{CreateDomain, CreateProfile, CreateResource};
use serde_json::json;

#[test]
fn domain_normalizes_and_rejects_invalid_fields() {
    let domain = serde_json::from_value::<CreateDomain>(json!({"name":" Example.TEST "}))
        .unwrap()
        .validate()
        .unwrap();
    assert_eq!(domain.name, "example.test");
    for value in [
        json!({"name":"-bad.test"}),
        json!({"name":"bad.test","organization_id":"org"}),
        json!({"name":"bad/name"}),
        json!({"name":""}),
        json!({"name":"bad..test"}),
        json!({"name":"bad.-test"}),
        json!({"name":"bad.test\n"}),
        json!({"name":format!("{}.test", "a".repeat(64))}),
    ] {
        assert!(serde_json::from_value::<CreateDomain>(value)
            .ok()
            .and_then(CreateDomain::validate)
            .is_none());
    }
}

#[test]
fn profile_requires_bounded_decimal_version_and_known_type() {
    let valid = json!({"trust_domain_id":"domain","name":"server","version":"9223372036854775807","profile_type":"server"});
    assert!(serde_json::from_value::<CreateProfile>(valid.clone())
        .unwrap()
        .validate()
        .is_some());
    for (field, value) in [
        ("version", json!("0")),
        ("version", json!("9223372036854775808")),
        ("version", json!("1.0")),
        ("version", json!(1)),
        ("profile_type", json!("unknown")),
        ("organization_id", json!("org")),
    ] {
        let mut input = valid.clone();
        input[field] = value;
        assert!(serde_json::from_value::<CreateProfile>(input)
            .ok()
            .and_then(CreateProfile::validate)
            .is_none());
    }
}

#[test]
fn fingerprint_binds_operation_and_all_profile_fields() {
    let input =
        json!({"trust_domain_id":"domain","name":"server","version":"1","profile_type":"server"});
    let fingerprint = |value| {
        let profile = serde_json::from_value::<CreateProfile>(value)
            .unwrap()
            .validate()
            .unwrap();
        CreateResource::Profile(profile).fingerprint()
    };
    let original = fingerprint(input.clone());
    assert_eq!(original, fingerprint(input.clone()));
    for (field, value) in [
        ("trust_domain_id", json!("other")),
        ("name", json!("other")),
        ("version", json!("2")),
        ("profile_type", json!("client")),
    ] {
        let mut changed = input.clone();
        changed[field] = value;
        assert_ne!(original, fingerprint(changed));
    }
}
