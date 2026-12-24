//! Read-only result records returned by an admission-bound ACME signer.

use super::{has_control, validate_digest, AcmeFinalizeSignerPolicy, AcmeFinalizeSignerRequest};
use crate::private_ca_signer::{CertificateSignResult, SignerBoundaryError};
use sha2::{Digest, Sha256};

impl AcmeFinalizeSignerRequest {
    /// Bind every field of the versioned, fixed-order ACME request wire.
    pub fn policy_sha256(&self) -> String {
        let wire = serde_json::to_vec(&self.to_wire()).expect("ACME request wire serializes");
        let mut digest = Sha256::new();
        digest.update(b"keylo.private-acme.signer-policy.v1\0");
        digest.update(wire);
        hex::encode(digest.finalize())
    }
}

impl AcmeFinalizeSignerPolicy {
    pub fn policy_sha256(&self) -> String {
        self.expected.policy_sha256()
    }
}

/// Public metadata retained by a signer for a read-only result lookup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeFinalizeSignerStoredResult {
    admission_id: String,
    attempt: i64,
    request_sha256: String,
    public_key_sha256: String,
    policy_sha256: String,
    outcome: AcmeFinalizeSignerStoredOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeFinalizeSignerStoredOutcome {
    Pending,
    Completed(CertificateSignResult),
    Rejected(String),
}

impl AcmeFinalizeSignerStoredResult {
    pub fn new(
        admission_id: &str,
        attempt: i64,
        request_sha256: &str,
        public_key_sha256: &str,
        policy_sha256: &str,
        outcome: AcmeFinalizeSignerStoredOutcome,
    ) -> Result<Self, SignerBoundaryError> {
        if admission_id.trim().is_empty()
            || admission_id.len() > 255
            || has_control(admission_id)
            || attempt <= 0
            || validate_digest(request_sha256).is_err()
            || validate_digest(public_key_sha256).is_err()
            || validate_digest(policy_sha256).is_err()
            || matches!(&outcome, AcmeFinalizeSignerStoredOutcome::Rejected(code) if !valid_result_code(code))
        {
            return Err(SignerBoundaryError::InvalidField(
                "acme_signer_stored_result",
            ));
        }
        Ok(Self {
            admission_id: admission_id.to_owned(),
            attempt,
            request_sha256: request_sha256.to_owned(),
            public_key_sha256: public_key_sha256.to_owned(),
            policy_sha256: policy_sha256.to_owned(),
            outcome,
        })
    }

    pub(crate) fn matches_policy(&self, policy: &AcmeFinalizeSignerPolicy, attempt: i64) -> bool {
        self.admission_id == policy.admission_id()
            && self.attempt == attempt
            && self.request_sha256 == policy.request_sha256()
            && self.public_key_sha256 == policy.public_key_sha256()
            && self.policy_sha256 == policy.policy_sha256()
    }

    pub(crate) fn into_outcome(self) -> AcmeFinalizeSignerStoredOutcome {
        self.outcome
    }
}

/// Read one persisted result without invoking the signer again.
pub trait RestrictedAcmeFinalizeSignerResultReader: Send + Sync {
    fn read_acme_finalize_result(
        &self,
        admission_id: &str,
        attempt: i64,
    ) -> Result<Option<AcmeFinalizeSignerStoredResult>, SignerBoundaryError>;
}

pub(crate) fn valid_result_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}
