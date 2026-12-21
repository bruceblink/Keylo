use serde_json::Value;
use std::collections::BTreeSet;

const FIXTURE: &str = include_str!("../docs/design/fixtures/KEYLO_T0_THREAT_MODEL.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("T0 threat model fixture must be valid JSON")
}

fn string_field<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} must be a string"))
}

fn sorted_unique_ids(values: &[Value], label: &str) -> Vec<String> {
    let ids: Vec<String> = values
        .iter()
        .map(|value| string_field(value, "id").to_owned())
        .collect();
    let unique: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), ids.len(), "{label} ids must be unique");
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "{label} ids must be deterministically sorted");
    ids
}

#[test]
fn threat_model_fixture_has_stable_schema_and_boundary() {
    let fixture = fixture();
    assert_eq!(fixture["schema_version"], 1);
    assert_eq!(fixture["kind"], "keylo_t0_threat_model");
    assert_eq!(fixture["status"], "design-baseline");
    assert_eq!(fixture["contains_sensitive_data"], false);
    assert!(!string_field(&fixture, "evidence_boundary").is_empty());

    let assets = fixture["assets"]
        .as_array()
        .expect("assets must be an array");
    let boundaries = fixture["trust_boundaries"]
        .as_array()
        .expect("trust_boundaries must be an array");
    let threats = fixture["threats"]
        .as_array()
        .expect("threats must be an array");
    let invariants = fixture["invariants"]
        .as_array()
        .expect("invariants must be an array");
    assert_eq!(assets.len(), 6);
    assert_eq!(boundaries.len(), 6);
    assert_eq!(threats.len(), 9);
    assert_eq!(invariants.len(), 8);
    sorted_unique_ids(assets, "asset");
    sorted_unique_ids(boundaries, "boundary");
    sorted_unique_ids(threats, "threat");
    sorted_unique_ids(invariants, "invariant");
}

#[test]
fn threat_entries_have_controls_and_explicit_status() {
    let fixture = fixture();
    let threats = fixture["threats"]
        .as_array()
        .expect("threats must be an array");
    for threat in threats {
        let id = string_field(threat, "id");
        assert!(id.starts_with("T0-"), "unexpected threat id: {id}");
        assert!(matches!(
            string_field(threat, "status"),
            "implemented" | "needs-review" | "not-implemented"
        ));
        for field in ["scenario", "current_control", "unresolved_boundary"] {
            assert!(
                !string_field(threat, field).trim().is_empty(),
                "{id}: {field}"
            );
        }
    }
}

#[test]
fn invariants_are_fail_closed_and_owned() {
    let fixture = fixture();
    let invariants = fixture["invariants"]
        .as_array()
        .expect("invariants must be an array");
    for invariant in invariants {
        let id = string_field(invariant, "id");
        assert!(id.starts_with("INV-"), "unexpected invariant id: {id}");
        assert!(matches!(
            string_field(invariant, "status"),
            "implemented" | "needs-review" | "not-implemented"
        ));
        assert_eq!(invariant["fail_closed"], true, "{id} must fail closed");
        assert!(
            !string_field(invariant, "owner").trim().is_empty(),
            "{id}: owner"
        );
        assert!(
            !string_field(invariant, "statement").trim().is_empty(),
            "{id}: statement"
        );
    }
}

#[test]
fn fixture_is_deterministic_and_contains_no_sensitive_payload() {
    let first = fixture();
    let second = fixture();
    assert_eq!(first, second);
    let serialized = FIXTURE.to_ascii_lowercase();
    for marker in [
        "-----begin ",
        "bearer ey",
        "ghp_",
        "sk_live_",
        "private_key_value",
        "secret_value",
    ] {
        assert!(
            !serialized.contains(marker),
            "fixture contains sensitive marker: {marker}"
        );
    }
}
