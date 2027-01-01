pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/trust-domains",
        "post",
        "createPlatformTrustDomain",
        "platform",
        "platform.private_ca.trust_domains.write",
    ),
    (
        "/platform/certificate-profiles",
        "post",
        "createPlatformCertificateProfile",
        "platform",
        "platform.private_ca.profiles.write",
    ),
];
use super::{matches_schema, resolve, specification};
use serde_json::json;

#[test]
fn ca_creation_requires_strict_inputs_permissions_and_step_up() {
    let spec = specification();
    let domain = &spec["paths"][OPERATIONS[0].0]["post"];
    let profile = &spec["paths"][OPERATIONS[1].0]["post"];
    assert_eq!(
        domain["x-additional-required-permissions"],
        json!(["platform.private_ca.trust_domains.read"])
    );
    assert_eq!(
        profile["x-additional-required-permissions"],
        json!([
            "platform.private_ca.profiles.read",
            "platform.private_ca.trust_domains.read"
        ])
    );
    for operation in [domain, profile] {
        let headers: Vec<_> = operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| resolve(&spec, value))
            .collect();
        for name in ["Origin", "Idempotency-Key", "X-Step-Up-Proof"] {
            assert_eq!(
                headers
                    .iter()
                    .find(|header| header["name"] == name)
                    .unwrap()["required"],
                name != "X-Step-Up-Proof"
            );
        }
        assert!(!headers.iter().any(|header| header["name"] == "If-Match"));
        let response = resolve(&spec, &operation["responses"]["201"]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        assert_eq!(
            response["headers"]["ETag"]["schema"]["pattern"],
            r#"^"[0-9a-f]{64}"$"#
        );
    }
    let domain_schema = &domain["requestBody"]["content"]["application/json"]["schema"];
    assert!(matches_schema(
        &spec,
        domain_schema,
        &json!({"name":"example.test"})
    ));
    assert!(!matches_schema(
        &spec,
        domain_schema,
        &json!({"name":"example.test","organization_id":"org"})
    ));
    let profile_schema = &profile["requestBody"]["content"]["application/json"]["schema"];
    let input =
        json!({"trust_domain_id":"domain","name":"server","version":"1","profile_type":"server"});
    assert!(matches_schema(&spec, profile_schema, &input));
    for (field, value) in [
        ("version", json!(1)),
        ("version", json!("0")),
        ("version", json!("01")),
        ("version", json!("1.5")),
        ("profile_type", json!("unknown")),
        ("tenant_id", json!("tenant")),
    ] {
        let mut invalid = input.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, profile_schema, &invalid));
    }
    for kind in ["server", "client", "machine", "intermediate"] {
        let mut valid = input.clone();
        valid["profile_type"] = json!(kind);
        assert!(matches_schema(&spec, profile_schema, &valid));
    }
}

#[test]
fn ca_creation_detail_and_filter_contracts() {
    let spec = specification();
    let domain = &spec["paths"][OPERATIONS[0].0];
    let profile = &spec["paths"][OPERATIONS[1].0];
    for (path, status) in [(domain, "active"), (profile, "draft")] {
        let names: Vec<_> = path["get"]["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| resolve(&spec, value)["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["page", "page_size", "q", "status"]);
        let response = resolve(&spec, &path["post"]["responses"]["201"]);
        let content = &response["content"]["application/json"];
        assert!(matches_schema(
            &spec,
            &content["schema"],
            &content["example"]
        ));
        assert_eq!(content["example"]["status"], status);
    }
    let detail = &spec["components"]["schemas"]["PlatformCertificateProfileDetail"];
    let example = json!({"id":"p","name":"server","trust_domain_id":"d","trust_domain":"example.test",
        "version":"9007199254740993","profile_type":"server","status":"draft","activation_available":true});
    assert!(matches_schema(&spec, detail, &example));
    for status in ["draft", "active", "retired", "revoked"] {
        let mut valid = example.clone();
        valid["status"] = json!(status);
        assert!(matches_schema(&spec, detail, &valid));
    }
    let domain_schema = &spec["components"]["schemas"]["PlatformTrustDomain"];
    for status in ["active", "disabled", "retired"] {
        assert!(matches_schema(
            &spec,
            domain_schema,
            &json!({"id":"d","name":"example.test","status":status})
        ));
    }
    for (field, value) in [
        ("version", json!(1)),
        ("status", json!("unknown")),
        ("organization_id", json!("org")),
    ] {
        let mut invalid = example.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, detail, &invalid));
    }
}
