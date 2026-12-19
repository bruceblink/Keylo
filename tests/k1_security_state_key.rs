use keylo::security_state_key::{lock_digest, oauth_digest, rate_digest};
use serde_json::Value;
use std::collections::HashSet;

const VECTOR_FIXTURE: &str =
    include_str!("../docs/design/fixtures/K1_SECURITY_STATE_KEY_VECTORS.json");

fn fixture() -> Value {
    serde_json::from_str(VECTOR_FIXTURE).expect("valid security state key vector JSON")
}

fn digest_for(case: &Value) -> Result<[u8; 32], String> {
    let family = case["family"]
        .as_str()
        .ok_or_else(|| "family must be a string".to_owned())?;
    let namespace = case["namespace"]
        .as_str()
        .ok_or_else(|| "namespace must be a string".to_owned())?;
    let logical_key = case["logical_key"]
        .as_str()
        .ok_or_else(|| "logical_key must be a string".to_owned())?;
    match family {
        "rate" => rate_digest(namespace, logical_key).map_err(|error| format!("{error:?}")),
        "lock" => lock_digest(namespace, logical_key).map_err(|error| format!("{error:?}")),
        "oauth" => oauth_digest(namespace, logical_key).map_err(|error| format!("{error:?}")),
        other => Err(format!("unknown family {other}")),
    }
}

#[test]
fn fixed_vectors_match_versioned_sha256_encoding() {
    let fixture = fixture();
    assert_eq!(fixture["schema_version"], 1);
    assert_eq!(
        fixture["encoding"]["tag_ascii"],
        "keylo/security-state-key/v1"
    );
    assert_eq!(fixture["encoding"]["tag_terminator_hex"], "00");
    assert_eq!(
        fixture["encoding"]["length"],
        "unsigned_32_bit_big_endian_UTF8_byte_count"
    );
    assert_eq!(fixture["encoding"]["output"], "32_byte_SHA_256");

    let valid_vectors = fixture["valid_vectors"]
        .as_array()
        .expect("valid_vectors must be an array");
    assert_eq!(valid_vectors.len(), 15);
    let mut observed = HashSet::new();
    for case in valid_vectors {
        let digest = digest_for(case).unwrap_or_else(|error| panic!("{}: {error}", case["id"]));
        let expected = hex::decode(
            case["expected_sha256"]
                .as_str()
                .expect("expected_sha256 must be a string"),
        )
        .expect("expected_sha256 must be hexadecimal");
        assert_eq!(expected.len(), 32, "{}: digest length", case["id"]);
        assert_eq!(digest.as_slice(), expected.as_slice(), "{}", case["id"]);
        assert!(
            observed.insert(digest),
            "{}: digest aliases another vector",
            case["id"]
        );
    }
}

#[test]
fn invalid_vectors_fail_closed() {
    let fixture = fixture();
    let invalid_vectors = fixture["invalid_vectors"]
        .as_array()
        .expect("invalid_vectors must be an array");
    assert_eq!(invalid_vectors.len(), 4);
    for case in invalid_vectors {
        assert!(
            digest_for(case).is_err(),
            "{}: invalid key input was accepted",
            case["id"]
        );
    }
}

#[test]
fn empty_legacy_segments_are_covered_by_fixed_vectors() {
    let fixture = fixture();
    let namespace_empty = fixture["valid_vectors"]
        .as_array()
        .expect("valid_vectors must be an array")
        .iter()
        .find(|case| case["id"] == "KEY-06")
        .expect("KEY-06 fixture");
    let logical_key_empty = fixture["valid_vectors"]
        .as_array()
        .expect("valid_vectors must be an array")
        .iter()
        .find(|case| case["id"] == "KEY-13")
        .expect("KEY-13 fixture");
    assert_eq!(namespace_empty["namespace"], "");
    assert_eq!(logical_key_empty["logical_key"], "");
    assert!(digest_for(namespace_empty).is_ok());
    assert!(digest_for(logical_key_empty).is_ok());
}
