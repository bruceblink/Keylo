use serde_json::Value;
use std::collections::BTreeSet;

const FIXTURE: &str =
    include_str!("../docs/design/fixtures/KEYLO_T0_CERTIFICATE_NEGATIVE_CASES.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("certificate negative-case fixture must be valid JSON")
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} must be a string"))
}

#[test]
fn fixture_has_stable_schema_and_sorted_unique_cases() {
    let fixture = fixture();
    assert_eq!(fixture["schema_version"], 1);
    assert_eq!(fixture["kind"], "keylo_t0_certificate_negative_cases");
    assert_eq!(fixture["status"], "design-only");
    assert_eq!(fixture["contains_sensitive_data"], false);

    let cases = fixture["cases"].as_array().expect("cases must be an array");
    assert_eq!(cases.len(), 14);
    let ids: Vec<&str> = cases.iter().map(|case| text(case, "id")).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len());
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
}

#[test]
fn cases_require_rejection_or_isolation_metadata() {
    let fixture = fixture();
    let cases = fixture["cases"].as_array().expect("cases must be an array");
    for case in cases {
        assert!(text(case, "id").starts_with("cert-negative-"));
        assert!(!text(case, "category").is_empty());
        assert!(!text(case, "input_summary").is_empty());
        assert!(!text(case, "owner").is_empty());
        assert_eq!(text(case, "status"), "design-only");
        assert!(matches!(
            text(case, "expected_outcome"),
            "reject" | "quarantine"
        ));
        assert!(matches!(
            text(case, "expected_status"),
            "rejected" | "unknown-isolated"
        ));
        assert!(matches!(
            text(case, "failure_mode"),
            "fail-closed" | "manual-confirmation"
        ));
    }
}

#[test]
fn unknown_signer_result_is_isolated() {
    let fixture = fixture();
    let cases = fixture["cases"].as_array().expect("cases must be an array");
    let unknown = cases
        .iter()
        .find(|case| text(case, "id") == "cert-negative-unknown-signer-result")
        .expect("unknown signer case must exist");
    assert_eq!(text(unknown, "expected_outcome"), "quarantine");
    assert_eq!(text(unknown, "expected_status"), "unknown-isolated");
    assert_eq!(text(unknown, "failure_mode"), "manual-confirmation");
}

#[test]
fn fixture_contains_no_sensitive_payload_markers() {
    let fixture = FIXTURE.to_ascii_lowercase();
    for marker in [
        "-----begin ",
        "private_key",
        "secret_value",
        "bearer ey",
        "ghp_",
        "sk_live_",
    ] {
        assert!(!fixture.contains(marker), "fixture contains {marker}");
    }
}
