use keylo::private_ca_crl_artifact::CrlArtifactMetadata;
use keylo::private_ca_crl_freshness::{
    default_crl_freshness_policy, validate_crl_freshness, CrlFreshnessError, CrlFreshnessPolicy,
    PRIVATE_CA_CRL_DEFAULT_MAX_LIFETIME_SECONDS, PRIVATE_CA_CRL_DEFAULT_MAX_STALENESS_SECONDS,
};

fn metadata(this_update: i64, next_update: Option<i64>) -> CrlArtifactMetadata {
    CrlArtifactMetadata {
        issuer: "C=US, O=Keylo Test, CN=CRL CA".to_owned(),
        this_update,
        next_update,
    }
}

fn policy() -> CrlFreshnessPolicy {
    CrlFreshnessPolicy::new(100, 200).expect("policy must be valid")
}

#[test]
fn accepts_current_crl_at_staleness_and_lifetime_boundaries() {
    assert_eq!(
        validate_crl_freshness(&metadata(900, Some(1100)), 1000, policy()),
        Ok(())
    );
    assert_eq!(
        validate_crl_freshness(
            &metadata(900, Some(1100)),
            1000,
            CrlFreshnessPolicy::new(100, 200).unwrap()
        ),
        Ok(())
    );
}

#[test]
fn rejects_invalid_state_and_expired_or_stale_values() {
    assert_eq!(
        validate_crl_freshness(&metadata(1001, Some(1100)), 1000, policy()),
        Err(CrlFreshnessError::NotYetValid)
    );
    assert_eq!(
        validate_crl_freshness(&metadata(900, None), 1000, policy()),
        Err(CrlFreshnessError::NextUpdateMissing)
    );
    assert_eq!(
        validate_crl_freshness(&metadata(900, Some(1000)), 1000, policy()),
        Err(CrlFreshnessError::Expired)
    );
    assert_eq!(
        validate_crl_freshness(&metadata(899, Some(1100)), 1000, policy()),
        Err(CrlFreshnessError::Stale)
    );
    assert_eq!(
        validate_crl_freshness(&metadata(900, Some(1201)), 1000, policy()),
        Err(CrlFreshnessError::LifetimeTooLong)
    );
}

#[test]
fn rejects_invalid_policy_and_timestamp_overflow() {
    assert_eq!(
        CrlFreshnessPolicy::new(0, 1),
        Err(CrlFreshnessError::PolicyInvalid)
    );
    assert_eq!(
        CrlFreshnessPolicy::new(1, -1),
        Err(CrlFreshnessError::PolicyInvalid)
    );
    assert_eq!(
        validate_crl_freshness(&metadata(i64::MIN, Some(i64::MAX)), i64::MAX - 1, policy()),
        Err(CrlFreshnessError::TimestampOverflow)
    );
    assert_eq!(
        validate_crl_freshness(&metadata(i64::MIN, Some(i64::MAX)), i64::MIN + 1, policy()),
        Err(CrlFreshnessError::TimestampOverflow)
    );
}

#[test]
fn default_http_policy_is_positive_and_centralized() {
    let policy = default_crl_freshness_policy();
    assert_eq!(
        policy.max_staleness_seconds,
        PRIVATE_CA_CRL_DEFAULT_MAX_STALENESS_SECONDS
    );
    assert_eq!(
        policy.max_lifetime_seconds,
        PRIVATE_CA_CRL_DEFAULT_MAX_LIFETIME_SECONDS
    );
    assert!(policy.max_staleness_seconds > 0);
    assert!(policy.max_lifetime_seconds > policy.max_staleness_seconds);
}
