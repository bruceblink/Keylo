//! Pure Rust preflight tests for private CA renewal task metadata.
//!
//! These tests do not connect to PostgreSQL, start a scheduler worker, or
//! contact a CA. They only validate the ten-field JSON emitted by T5.4.

use keylo::private_ca_renewal_scheduler::{
    parse_certificate_renewal_task_input, validate_certificate_renewal_task_input,
    CertificateRenewalTaskMetadata, CertificateRenewalTaskMetadataError,
    CertificateRenewalTaskPreparationError, PRIVATE_CA_RENEWAL_METADATA_INVALID,
    PRIVATE_CA_RENEWAL_REVALIDATION_FAILED,
};
use serde_json::{json, Value};

fn valid_input() -> Value {
    json!({
        "certificate_id": "certificate-1",
        "order_id": "order-1",
        "profile_id": "profile-1",
        "trust_domain_id": "domain-1",
        "tenant_id": "tenant-1",
        "organization_id": "organization-1",
        "subject": "spiffe://example.test/workload/one",
        "serial_number": "serial-1",
        "certificate_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "not_after": "2026-12-25T18:00:00"
    })
}

fn assert_invalid(input: Value) {
    let error = parse_certificate_renewal_task_input(&input).expect_err("input must be rejected");
    assert_eq!(error, CertificateRenewalTaskMetadataError::Invalid);
    assert_eq!(error.to_string(), "private_ca_renewal_metadata_invalid");
}

#[test]
fn parses_valid_t54_metadata_without_external_side_effects() {
    let metadata = parse_certificate_renewal_task_input(&valid_input()).expect("valid metadata");
    assert_eq!(
        metadata,
        CertificateRenewalTaskMetadata {
            certificate_id: "certificate-1".to_owned(),
            order_id: "order-1".to_owned(),
            profile_id: "profile-1".to_owned(),
            trust_domain_id: "domain-1".to_owned(),
            tenant_id: Some("tenant-1".to_owned()),
            organization_id: Some("organization-1".to_owned()),
            subject: "spiffe://example.test/workload/one".to_owned(),
            serial_number: "serial-1".to_owned(),
            certificate_sha256: "a".repeat(64),
            not_after: "2026-12-25T18:00:00".to_owned(),
        }
    );
}

#[test]
fn validates_metadata_with_stable_preparation_error_classification() {
    let metadata = validate_certificate_renewal_task_input(&valid_input()).expect("valid metadata");
    assert_eq!(metadata.certificate_id, "certificate-1");

    let mut invalid = valid_input();
    invalid["certificate_id"] = json!("");
    let error = validate_certificate_renewal_task_input(&invalid)
        .expect_err("invalid metadata must fail before database access");
    assert_eq!(error.code(), PRIVATE_CA_RENEWAL_METADATA_INVALID);
    assert_eq!(error.to_string(), PRIVATE_CA_RENEWAL_METADATA_INVALID);
    assert!(!error.is_retryable());
    assert!(matches!(
        error,
        CertificateRenewalTaskPreparationError::MetadataInvalid(
            CertificateRenewalTaskMetadataError::Invalid
        )
    ));

    let infrastructure = CertificateRenewalTaskPreparationError::RevalidationFailed(
        anyhow::anyhow!("connection refused"),
    );
    assert_eq!(
        infrastructure.code(),
        PRIVATE_CA_RENEWAL_REVALIDATION_FAILED
    );
    assert_eq!(
        infrastructure.to_string(),
        PRIVATE_CA_RENEWAL_REVALIDATION_FAILED
    );
    assert!(infrastructure.is_retryable());
}

#[test]
fn rejects_missing_required_field() {
    let mut input = valid_input();
    input
        .as_object_mut()
        .expect("valid input is an object")
        .remove("order_id");
    assert_invalid(input);
}

#[test]
fn rejects_unknown_field() {
    let mut input = valid_input();
    input
        .as_object_mut()
        .expect("valid input is an object")
        .insert("unexpected".to_owned(), json!("value"));
    assert_invalid(input);
}

#[test]
fn rejects_invalid_digest() {
    let mut input = valid_input();
    input["certificate_sha256"] = json!("g".repeat(64));
    assert_invalid(input);

    let mut input = valid_input();
    input["certificate_sha256"] = json!("a".repeat(63));
    assert_invalid(input);
}

#[test]
fn rejects_wrong_field_type() {
    let mut input = valid_input();
    input["certificate_id"] = json!(42);
    assert_invalid(input);

    let mut input = valid_input();
    input["tenant_id"] = json!(false);
    assert_invalid(input);
}

#[test]
fn rejects_empty_ids_and_invalid_not_after() {
    let mut input = valid_input();
    input["certificate_id"] = json!("");
    assert_invalid(input);

    let mut input = valid_input();
    input["not_after"] = json!("2026-12-25");
    assert_invalid(input);
}
