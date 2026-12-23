//! Pure Rust preflight tests for private CA CRL refresh task metadata.
//!
//! These tests do not connect to PostgreSQL or start a scheduler worker. They
//! only validate the six metadata fields and stable preparation errors.

use keylo::private_ca_crl_scheduler::{
    parse_private_ca_crl_refresh_task_input, validate_private_ca_crl_refresh_task_input,
    PrivateCaCrlRefreshTaskPreparationError, PRIVATE_CA_CRL_METADATA_INVALID,
    PRIVATE_CA_CRL_REVALIDATION_FAILED, PRIVATE_CA_CRL_TASK_STALE,
};
use serde_json::{json, Value};

fn valid_input() -> Value {
    json!({
        "trust_domain_id": "domain-1",
        "trust_domain": "example.test",
        "tenant_id": "tenant-1",
        "organization_id": "organization-1",
        "snapshot_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "revoked_entry_count": 2
    })
}

#[test]
fn parses_exact_six_field_metadata_without_external_side_effects() {
    let metadata = parse_private_ca_crl_refresh_task_input(&valid_input()).expect("valid metadata");
    assert_eq!(metadata.trust_domain_id, "domain-1");
    assert_eq!(metadata.trust_domain, "example.test");
    assert_eq!(metadata.tenant_id.as_deref(), Some("tenant-1"));
    assert_eq!(metadata.organization_id.as_deref(), Some("organization-1"));
    assert_eq!(metadata.snapshot_sha256, "a".repeat(64));
    assert_eq!(metadata.revoked_entry_count, 2);
    assert_eq!(valid_input().as_object().expect("metadata object").len(), 6);
}

#[test]
fn validates_metadata_and_classifies_invalid_input_stably() {
    let metadata = validate_private_ca_crl_refresh_task_input(&valid_input())
        .expect("valid metadata must pass preparation validation");
    assert_eq!(metadata.revoked_entry_count, 2);

    let mut invalid = valid_input();
    invalid["snapshot_sha256"] = json!("g".repeat(64));
    let error = validate_private_ca_crl_refresh_task_input(&invalid)
        .expect_err("invalid digest must fail before database access");
    assert_eq!(error.code(), PRIVATE_CA_CRL_METADATA_INVALID);
    assert_eq!(error.to_string(), PRIVATE_CA_CRL_METADATA_INVALID);
    assert!(!error.is_retryable());
    assert!(matches!(
        error,
        PrivateCaCrlRefreshTaskPreparationError::MetadataInvalid
    ));
}

#[test]
fn rejects_unknown_missing_wrong_scope_and_count_types() {
    let mut unknown = valid_input();
    unknown["unexpected"] = json!(true);
    assert_eq!(
        parse_private_ca_crl_refresh_task_input(&unknown)
            .expect_err("unknown field must fail")
            .code(),
        PRIVATE_CA_CRL_METADATA_INVALID
    );

    let mut missing = valid_input();
    missing
        .as_object_mut()
        .expect("metadata object")
        .remove("trust_domain_id");
    assert_eq!(
        parse_private_ca_crl_refresh_task_input(&missing)
            .expect_err("missing field must fail")
            .code(),
        PRIVATE_CA_CRL_METADATA_INVALID
    );

    let mut empty_scope = valid_input();
    empty_scope["tenant_id"] = json!(" ");
    assert_eq!(
        parse_private_ca_crl_refresh_task_input(&empty_scope)
            .expect_err("blank optional scope must fail")
            .code(),
        PRIVATE_CA_CRL_METADATA_INVALID
    );

    let mut wrong_count = valid_input();
    wrong_count["revoked_entry_count"] = json!(-1);
    assert_eq!(
        parse_private_ca_crl_refresh_task_input(&wrong_count)
            .expect_err("negative count must fail")
            .code(),
        PRIVATE_CA_CRL_METADATA_INVALID
    );
}

#[test]
fn stale_and_revalidation_failures_have_stable_retry_boundaries() {
    let stale = PrivateCaCrlRefreshTaskPreparationError::Stale;
    assert_eq!(stale.code(), PRIVATE_CA_CRL_TASK_STALE);
    assert_eq!(stale.to_string(), PRIVATE_CA_CRL_TASK_STALE);
    assert!(!stale.is_retryable());

    let failed = PrivateCaCrlRefreshTaskPreparationError::RevalidationFailed(anyhow::anyhow!(
        "connection refused"
    ));
    assert_eq!(failed.code(), PRIVATE_CA_CRL_REVALIDATION_FAILED);
    assert_eq!(failed.to_string(), PRIVATE_CA_CRL_REVALIDATION_FAILED);
    assert!(failed.is_retryable());
}
