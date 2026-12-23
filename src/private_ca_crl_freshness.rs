//! Freshness policy checks for already verified public CRL metadata.
//!
//! This module uses Unix seconds and bounded integer arithmetic. It does not
//! parse or generate DER, access a database, call a signer, or persist bytes.

use std::{error::Error, fmt};

use crate::private_ca_crl_artifact::{CrlArtifactMetadata, VerifiedCrlArtifact};

pub const PRIVATE_CA_CRL_FRESHNESS_POLICY_INVALID: &str = "private_ca_crl_freshness_policy_invalid";
pub const PRIVATE_CA_CRL_FRESHNESS_NOT_YET_VALID: &str = "private_ca_crl_freshness_not_yet_valid";
pub const PRIVATE_CA_CRL_FRESHNESS_NEXT_UPDATE_MISSING: &str =
    "private_ca_crl_freshness_next_update_missing";
pub const PRIVATE_CA_CRL_FRESHNESS_EXPIRED: &str = "private_ca_crl_freshness_expired";
pub const PRIVATE_CA_CRL_FRESHNESS_STALE: &str = "private_ca_crl_freshness_stale";
pub const PRIVATE_CA_CRL_FRESHNESS_LIFETIME_TOO_LONG: &str =
    "private_ca_crl_freshness_lifetime_too_long";
pub const PRIVATE_CA_CRL_FRESHNESS_TIMESTAMP_OVERFLOW: &str =
    "private_ca_crl_freshness_timestamp_overflow";

/// Maximum age accepted by the human-admin CRL delivery route.
///
/// The route receives a public CRL from the signer boundary and must reject a
/// signed artifact that is too old even when its signature and revoked serial
/// set still match the database snapshot. Seven days matches the normal CRL
/// publication interval used by the local OpenSSL fixtures while allowing a
/// bounded delivery delay.
pub const PRIVATE_CA_CRL_DEFAULT_MAX_STALENESS_SECONDS: i64 = 7 * 24 * 60 * 60;

/// Maximum `nextUpdate - thisUpdate` lifetime accepted by the human-admin
/// delivery route. The extra day permits a bounded clock or scheduling skew
/// without accepting a long-lived revocation list.
pub const PRIVATE_CA_CRL_DEFAULT_MAX_LIFETIME_SECONDS: i64 = 8 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrlFreshnessPolicy {
    pub max_staleness_seconds: i64,
    pub max_lifetime_seconds: i64,
}

impl CrlFreshnessPolicy {
    pub fn new(
        max_staleness_seconds: i64,
        max_lifetime_seconds: i64,
    ) -> Result<Self, CrlFreshnessError> {
        if max_staleness_seconds <= 0 || max_lifetime_seconds <= 0 {
            return Err(CrlFreshnessError::PolicyInvalid);
        }
        Ok(Self {
            max_staleness_seconds,
            max_lifetime_seconds,
        })
    }
}

/// Construct the fixed policy used by the HTTP delivery boundary.
///
/// Keeping the defaults in this module prevents route handlers from scattering
/// freshness numbers and gives pure tests one stable policy definition.
pub fn default_crl_freshness_policy() -> CrlFreshnessPolicy {
    CrlFreshnessPolicy::new(
        PRIVATE_CA_CRL_DEFAULT_MAX_STALENESS_SECONDS,
        PRIVATE_CA_CRL_DEFAULT_MAX_LIFETIME_SECONDS,
    )
    .expect("CRL freshness defaults must be valid")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrlFreshnessError {
    PolicyInvalid,
    NotYetValid,
    NextUpdateMissing,
    Expired,
    Stale,
    LifetimeTooLong,
    TimestampOverflow,
}

impl CrlFreshnessError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PolicyInvalid => PRIVATE_CA_CRL_FRESHNESS_POLICY_INVALID,
            Self::NotYetValid => PRIVATE_CA_CRL_FRESHNESS_NOT_YET_VALID,
            Self::NextUpdateMissing => PRIVATE_CA_CRL_FRESHNESS_NEXT_UPDATE_MISSING,
            Self::Expired => PRIVATE_CA_CRL_FRESHNESS_EXPIRED,
            Self::Stale => PRIVATE_CA_CRL_FRESHNESS_STALE,
            Self::LifetimeTooLong => PRIVATE_CA_CRL_FRESHNESS_LIFETIME_TOO_LONG,
            Self::TimestampOverflow => PRIVATE_CA_CRL_FRESHNESS_TIMESTAMP_OVERFLOW,
        }
    }
}

impl fmt::Display for CrlFreshnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CrlFreshnessError {}

pub fn validate_crl_freshness(
    metadata: &CrlArtifactMetadata,
    as_of: i64,
    policy: CrlFreshnessPolicy,
) -> Result<(), CrlFreshnessError> {
    if policy.max_staleness_seconds <= 0 || policy.max_lifetime_seconds <= 0 {
        return Err(CrlFreshnessError::PolicyInvalid);
    }
    if metadata.this_update > as_of {
        return Err(CrlFreshnessError::NotYetValid);
    }
    let Some(next_update) = metadata.next_update else {
        return Err(CrlFreshnessError::NextUpdateMissing);
    };
    if next_update <= as_of {
        return Err(CrlFreshnessError::Expired);
    }
    let age = as_of
        .checked_sub(metadata.this_update)
        .ok_or(CrlFreshnessError::TimestampOverflow)?;
    if age > policy.max_staleness_seconds {
        return Err(CrlFreshnessError::Stale);
    }
    let lifetime = next_update
        .checked_sub(metadata.this_update)
        .ok_or(CrlFreshnessError::TimestampOverflow)?;
    if lifetime > policy.max_lifetime_seconds {
        return Err(CrlFreshnessError::LifetimeTooLong);
    }
    Ok(())
}

pub fn validate_verified_crl_freshness(
    artifact: &VerifiedCrlArtifact,
    as_of: i64,
    policy: CrlFreshnessPolicy,
) -> Result<(), CrlFreshnessError> {
    validate_crl_freshness(artifact.metadata(), as_of, policy)
}
