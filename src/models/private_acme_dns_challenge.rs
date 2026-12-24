use chrono::NaiveDateTime;
use serde::Serialize;
use sqlx::FromRow;

use super::PrivateAcmeOrderSnapshot;

pub const PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING: &str = "pending";
pub const PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING: &str = "processing";
pub const PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID: &str = "valid";
pub const PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID: &str = "invalid";

/// Public DNS-01 challenge state and its exact approved order binding.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct PrivateAcmeDnsChallenge {
    pub id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub account_id: String,
    pub order_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub issuer_provider_id: String,
    pub grant_id: String,
    pub dns_name: String,
    pub token: String,
    pub status: String,
    pub attempt_count: i16,
    pub claim_generation: i64,
    pub claim_expires_at: Option<NaiveDateTime>,
    pub last_error_code: Option<String>,
    pub validated_at: Option<NaiveDateTime>,
    pub expires_at: NaiveDateTime,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// One exclusive validation claim returned to the DNS verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateAcmeDnsChallengeClaim {
    pub challenge: PrivateAcmeDnsChallenge,
    pub key_thumbprint: String,
    pub claim_generation: i64,
}

/// Result of attempting to claim a challenge for one DNS lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateAcmeDnsChallengeClaimResult {
    Claimed(PrivateAcmeDnsChallengeClaim),
    InProgress(PrivateAcmeDnsChallenge),
    Complete(PrivateAcmeDnsChallenge),
}

/// Result of a bounded DNS lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateAcmeDnsChallengeOutcome {
    Valid,
    Invalid,
    ResolverUnavailable,
}

/// Challenge and order snapshot committed by a DNS verifier result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateAcmeDnsChallengeFinish {
    pub challenge: PrivateAcmeDnsChallenge,
    pub order: PrivateAcmeOrderSnapshot,
}
