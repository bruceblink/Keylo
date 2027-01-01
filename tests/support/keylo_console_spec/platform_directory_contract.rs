//! 平台证书和信任目录的接口规格。

use super::{matches_schema, resolve, specification};

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "/platform/workload-identities",
        "get",
        "listPlatformWorkloadIdentities",
        "platform",
        "platform.workload_identities.read",
    ),
    (
        "/platform/certificate-profiles",
        "get",
        "listPlatformCertificateProfiles",
        "platform",
        "platform.private_ca.profiles.read",
    ),
    (
        "/platform/trust-domains",
        "get",
        "listPlatformTrustDomains",
        "platform",
        "platform.private_ca.trust_domains.read",
    ),
    (
        "/platform/certificates",
        "get",
        "listPlatformCertificates",
        "platform",
        "platform.private_ca.certificates.read",
    ),
    (
        "/platform/certificate-renewal-alerts",
        "get",
        "listPlatformCertificateRenewalAlerts",
        "platform",
        "platform.private_ca.certificates.read",
    ),
    (
        "/platform/identity-sources",
        "get",
        "listPlatformIdentitySources",
        "platform",
        "platform.identity_sources.read",
    ),
];

#[test]
fn platform_workload_identity_page_exposes_only_binding_metadata() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/workload-identities"]["get"];
    assert_eq!(
        endpoint["x-required-permission"],
        "platform.workload_identities.read"
    );
    let parameters = endpoint["parameters"].as_array().unwrap();
    assert_eq!(
        parameters
            .iter()
            .map(|p| resolve(&spec, p)["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["page", "page_size", "q", "status"]
    );
    assert_eq!(
        resolve(&spec, &parameters[3]["schema"])["enum"],
        serde_json::json!(["active", "revoked", "disabled"])
    );
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let example = &response["example"];
    assert!(matches_schema(&spec, &response["schema"], example));
    for field in [
        "uri_san",
        "certificate_sha256",
        "organization_id",
        "tenant_id",
        "revoke_reason",
        "credential",
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = serde_json::json!("hidden");
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
    for (field, value) in [
        ("principal_type", "user"),
        ("status", "expired"),
        ("not_before", "2026-12-29T00:00:00+08:00"),
        ("not_after", "2026-12-30T00:00:00.1234567Z"),
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = serde_json::json!(value);
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
    for name in ["Session", "SelectedSession"] {
        let permission =
            &spec["components"]["schemas"][name]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permission,
            &serde_json::json!("platform.workload_identities.read")
        ));
    }
}

#[test]
fn platform_certificate_page_excludes_sensitive_fields() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/certificates"]["get"];
    assert_eq!(
        endpoint["x-required-permission"],
        "platform.private_ca.certificates.read"
    );
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let mut example = response["example"].clone();
    assert!(matches_schema(&spec, &response["schema"], &example));
    example["items"][0]["chain_pem"] = serde_json::json!("unexpected");
    assert!(!matches_schema(&spec, &response["schema"], &example));
}

#[test]
fn platform_renewal_alert_page_limits_filters_and_fields() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/certificate-renewal-alerts"]["get"];
    let parameters = endpoint["parameters"].as_array().unwrap();
    assert_eq!(
        parameters
            .iter()
            .map(|p| resolve(&spec, p)["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["page", "page_size", "within_days", "severity"]
    );
    assert_eq!(resolve(&spec, &parameters[2]["schema"])["default"], 30);
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let example = &response["example"];
    assert!(matches_schema(&spec, &response["schema"], example));
    for field in [
        "renewal_task_id",
        "recovery_error_code",
        "certificate_pem",
        "tenant_id",
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = serde_json::json!("hidden");
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
    let mut invalid = example.clone();
    invalid["items"][0]["renewal_status"] = serde_json::json!("unknown");
    assert!(!matches_schema(&spec, &response["schema"], &invalid));
}

#[test]
fn platform_trust_domain_page_limits_fields_and_statuses() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/trust-domains"]["get"];
    let parameters = endpoint["parameters"].as_array().unwrap();
    assert_eq!(
        parameters
            .iter()
            .map(|value| resolve(&spec, value)["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["page", "page_size", "q", "status"]
    );
    assert_eq!(
        resolve(&spec, &parameters[3]["schema"])["enum"],
        serde_json::json!(["active", "disabled", "retired"])
    );
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let example = &response["example"];
    assert!(matches_schema(&spec, &response["schema"], example));
    for (field, value) in [
        ("status", "issued"),
        ("organization_id", "other"),
        ("tenant_id", "other"),
        ("created_at", "2026-01-01T00:00:00Z"),
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = serde_json::json!(value);
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
    for schema in ["Session", "SelectedSession"] {
        let permission =
            &spec["components"]["schemas"][schema]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permission,
            &serde_json::json!("platform.private_ca.trust_domains.read")
        ));
    }
}

#[test]
fn platform_certificate_profile_page_preserves_version_and_limits_fields() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/certificate-profiles"]["get"];
    assert_eq!(
        endpoint["x-required-permission"],
        "platform.private_ca.profiles.read"
    );
    for name in ["Session", "SelectedSession"] {
        let permissions =
            &spec["components"]["schemas"][name]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permissions,
            &serde_json::json!("platform.private_ca.profiles.read")
        ));
    }
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let example = &response["example"];
    assert!(matches_schema(&spec, &response["schema"], example));
    for (field, value) in [
        ("status", serde_json::json!("disabled")),
        ("version", serde_json::json!(9007199254740993_i64)),
        ("version", serde_json::json!("0")),
        ("profile_type", serde_json::json!("unknown")),
        ("organization_id", serde_json::json!("other")),
        ("tenant_id", serde_json::json!("other")),
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = value;
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
}
