use super::organization_role_input::{operation_key, strong_version, ReplaceRoles};
use axum::http::{header, HeaderMap, HeaderValue};

#[test]
fn only_one_strong_lowercase_version_is_accepted() {
    let mut headers = HeaderMap::new();
    assert_eq!(strong_version(&headers), Ok(None));
    let etag = format!("\"{}\"", "a".repeat(64));
    headers.insert(header::IF_MATCH, HeaderValue::from_str(&etag).unwrap());
    assert_eq!(strong_version(&headers), Ok(Some(etag.clone())));
    headers.append(header::IF_MATCH, HeaderValue::from_str(&etag).unwrap());
    assert!(strong_version(&headers).is_err());
    for value in [
        "*".to_owned(),
        format!("W/{etag}"),
        format!("{etag}, {etag}"),
        format!("\"{}\"", "A".repeat(64)),
    ] {
        headers.insert(header::IF_MATCH, HeaderValue::from_str(&value).unwrap());
        assert!(strong_version(&headers).is_err());
    }
}

#[test]
fn operation_keys_are_single_url_safe_values() {
    let mut headers = HeaderMap::new();
    assert!(operation_key(&headers).is_err());
    headers.insert(
        "idempotency-key",
        HeaderValue::from_static("operation-1234567"),
    );
    assert_eq!(operation_key(&headers).unwrap(), "operation-1234567");
    headers.append(
        "idempotency-key",
        HeaderValue::from_static("operation-1234567"),
    );
    assert!(operation_key(&headers).is_err());
    for value in [
        "short",
        "operation-123456!",
        "operation-1234567,operation-1234567",
    ] {
        headers.insert("idempotency-key", HeaderValue::from_static(value));
        assert!(operation_key(&headers).is_err());
    }
}

#[test]
fn role_sets_are_strict_and_canonical() {
    for body in [
        r#"{"role_ids":["a","a"]}"#,
        r#"{"role_ids":[""]}"#,
        r#"{"role_ids":[],"extra":1}"#,
    ] {
        assert!(serde_json::from_str::<ReplaceRoles>(body)
            .ok()
            .and_then(|r| r.normalize())
            .is_none());
    }
    let first = serde_json::from_str::<ReplaceRoles>(r#"{"role_ids":["b","a"]}"#)
        .unwrap()
        .normalize()
        .unwrap();
    let second = serde_json::from_str::<ReplaceRoles>(r#"{"role_ids":["a","b"]}"#)
        .unwrap()
        .normalize()
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(first, ["a", "b"]);
}
