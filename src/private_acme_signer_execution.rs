//! Conservative execution classification for an ACME admission-bound signer.

use std::{error::Error, fmt};

use sqlx::PgPool;

use crate::{
    db::private_acme_signer_call::{
        self, PrivateAcmeSignerCallClaim, PrivateAcmeSignerCallOutcome, PrivateAcmeSignerCallState,
    },
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_acme_signer::AcmeFinalizeSignerResponse,
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
    private_ca_signer_ipc::SignerIpcError,
};

#[cfg(unix)]
use crate::private_acme_signer::AcmeFinalizeSignerPolicy;

#[path = "private_acme_signer_recovery.rs"]
mod recovery;
pub use recovery::{
    recover_acme_finalize_certificate_result, recover_acme_finalize_signer_result,
    AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError,
};

/// Errors for one ACME signer call. The stable admission ID remains available
/// when the caller cannot prove whether the signer completed the operation.
#[derive(Debug)]
pub enum PrivateAcmeSignerCallError {
    Admission(anyhow::Error),
    NotSent {
        admission_id: String,
        source: PrivateCaSignerClientError,
    },
    OutcomeUnknown {
        admission_id: String,
        attempt: i64,
        source: PrivateCaSignerClientError,
    },
    PersistedUnresolved {
        admission_id: String,
        attempt: i64,
        state: &'static str,
        source: Option<anyhow::Error>,
    },
}

/// A receipt returned only after the durable call state accepted the signer result.
#[cfg(unix)]
pub(crate) struct PrivateAcmeCertificateIssue {
    pub(crate) policy: AcmeFinalizeSignerPolicy,
    pub(crate) attempt: i64,
    pub(crate) response: AcmeFinalizeSignerResponse,
}

impl PrivateAcmeSignerCallError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Admission(_) => "private_acme_signer_admission_preflight",
            Self::NotSent { .. } => "private_acme_signer_request_not_sent",
            Self::OutcomeUnknown { .. } | Self::PersistedUnresolved { .. } => {
                "private_acme_signer_outcome_unknown"
            }
        }
    }

    /// The caller may retry only when no request bytes could have reached the
    /// signer. This function never retries automatically.
    pub const fn safe_to_retry(&self) -> bool {
        matches!(self, Self::NotSent { .. })
    }

    pub fn admission_id(&self) -> Option<&str> {
        match self {
            Self::Admission(_) => None,
            Self::NotSent { admission_id, .. }
            | Self::OutcomeUnknown { admission_id, .. }
            | Self::PersistedUnresolved { admission_id, .. } => Some(admission_id),
        }
    }

    pub fn attempt(&self) -> Option<i64> {
        match self {
            Self::OutcomeUnknown { attempt, .. } | Self::PersistedUnresolved { attempt, .. } => {
                Some(*attempt)
            }
            _ => None,
        }
    }
}

impl fmt::Display for PrivateAcmeSignerCallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateAcmeSignerCallError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error.as_ref()),
            Self::NotSent { source, .. } | Self::OutcomeUnknown { source, .. } => Some(source),
            Self::PersistedUnresolved { source, .. } => source
                .as_ref()
                .map(|error| error.as_ref() as &(dyn Error + 'static)),
        }
    }
}

/// Commit a call claim before opening the signer socket. Saved results replay
/// from PostgreSQL; ambiguous outcomes never cause an automatic resend.
pub async fn execute_acme_finalize_signing(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    client: &PrivateCaSignerClient,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    let claim = private_acme_signer_call::claim_private_acme_signer_call(
        pool,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await
    .map_err(PrivateAcmeSignerCallError::Admission)?;
    match claim {
        PrivateAcmeSignerCallClaim::Existing(state) => replay_saved_state(state),
        PrivateAcmeSignerCallClaim::Start { policy, attempt } => {
            sign_claimed_call(pool, client, *policy, attempt).await
        }
    }
}

/// Run one D3-C issue operation through the same durable call slot as D3-B.
#[cfg(unix)]
pub(crate) async fn execute_acme_finalize_certificate_issuance(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    csr_der: &[u8],
    client: &PrivateCaSignerClient,
) -> Result<PrivateAcmeCertificateIssue, PrivateAcmeSignerCallError> {
    let claim = private_acme_signer_call::claim_private_acme_signer_call(
        pool,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await
    .map_err(PrivateAcmeSignerCallError::Admission)?;
    match claim {
        PrivateAcmeSignerCallClaim::Start { policy, attempt } => {
            issue_claimed_certificate(pool, client, *policy, attempt, csr_der).await
        }
        PrivateAcmeSignerCallClaim::Existing(state) => {
            let (admission_id, attempt, response) = match state {
                PrivateAcmeSignerCallState::Completed {
                    admission_id,
                    attempt,
                    result,
                } => (
                    admission_id.clone(),
                    attempt,
                    AcmeFinalizeSignerResponse::Completed {
                        admission_id,
                        result,
                    },
                ),
                PrivateAcmeSignerCallState::Rejected {
                    admission_id,
                    attempt,
                    code,
                } => (
                    admission_id.clone(),
                    attempt,
                    AcmeFinalizeSignerResponse::Rejected { admission_id, code },
                ),
                unresolved => return Err(persisted_unresolved(unresolved, None)),
            };
            let policy = crate::db::private_acme_finalize::prepare_private_acme_signer_policy(
                pool,
                trust_domain_id,
                account_id,
                order_id,
                csr,
            )
            .await
            .map_err(PrivateAcmeSignerCallError::Admission)?;
            if policy.admission_id() != admission_id {
                return Err(PrivateAcmeSignerCallError::Admission(anyhow::anyhow!(
                    "private_acme_signer_replay_admission_mismatch"
                )));
            }
            Ok(PrivateAcmeCertificateIssue {
                policy,
                attempt,
                response,
            })
        }
    }
}

#[cfg(unix)]
async fn issue_claimed_certificate(
    pool: &PgPool,
    client: &PrivateCaSignerClient,
    policy: crate::private_acme_signer::AcmeFinalizeSignerPolicy,
    attempt: i64,
    csr_der: &[u8],
) -> Result<PrivateAcmeCertificateIssue, PrivateAcmeSignerCallError> {
    let admission_id = policy.admission_id().to_owned();
    match client
        .issue_acme_certificate(&policy, attempt, csr_der)
        .await
    {
        Ok(response) => {
            let response = persist_response(pool, &admission_id, attempt, response).await?;
            Ok(PrivateAcmeCertificateIssue {
                policy,
                attempt,
                response,
            })
        }
        Err(source) if definitely_not_sent(&source) => {
            match persist_not_sent(pool, &admission_id, attempt, source).await {
                Err(error) => Err(error),
                Ok(_) => Err(PrivateAcmeSignerCallError::Admission(anyhow::anyhow!(
                    "private_acme_signer_retry_state_invalid"
                ))),
            }
        }
        Err(source) => match persist_unknown(pool, &admission_id, attempt, source).await {
            Err(error) => Err(error),
            Ok(_) => Err(PrivateAcmeSignerCallError::Admission(anyhow::anyhow!(
                "private_acme_signer_unknown_state_invalid"
            ))),
        },
    }
}

async fn sign_claimed_call(
    pool: &PgPool,
    client: &PrivateCaSignerClient,
    policy: crate::private_acme_signer::AcmeFinalizeSignerPolicy,
    attempt: i64,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    let admission_id = policy.admission_id().to_owned();
    match client.sign_acme_finalize(&policy).await {
        Ok(response) => persist_response(pool, &admission_id, attempt, response).await,
        Err(source) if definitely_not_sent(&source) => {
            persist_not_sent(pool, &admission_id, attempt, source).await
        }
        Err(source) => persist_unknown(pool, &admission_id, attempt, source).await,
    }
}

async fn persist_response(
    pool: &PgPool,
    admission_id: &str,
    attempt: i64,
    response: AcmeFinalizeSignerResponse,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    let stored = private_acme_signer_call::finish_private_acme_signer_call(
        pool,
        admission_id,
        attempt,
        PrivateAcmeSignerCallOutcome::Response(response.clone()),
    )
    .await;
    match stored {
        Ok(
            PrivateAcmeSignerCallState::Completed { .. }
            | PrivateAcmeSignerCallState::Rejected { .. },
        ) => Ok(response),
        Ok(state) => Err(persisted_unresolved(state, None)),
        Err(source) => Err(PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id: admission_id.to_owned(),
            attempt,
            state: "persistence_unknown",
            source: Some(source),
        }),
    }
}

async fn persist_not_sent(
    pool: &PgPool,
    admission_id: &str,
    attempt: i64,
    source: PrivateCaSignerClientError,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    match private_acme_signer_call::finish_private_acme_signer_call(
        pool,
        admission_id,
        attempt,
        PrivateAcmeSignerCallOutcome::NotSent(source.code().to_owned()),
    )
    .await
    {
        Ok(PrivateAcmeSignerCallState::NotSent { .. }) => {
            Err(PrivateAcmeSignerCallError::NotSent {
                admission_id: admission_id.to_owned(),
                source,
            })
        }
        Ok(state) => Err(persisted_unresolved(state, None)),
        Err(error) => Err(PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id: admission_id.to_owned(),
            attempt,
            state: "persistence_unknown",
            source: Some(error),
        }),
    }
}

async fn persist_unknown(
    pool: &PgPool,
    admission_id: &str,
    attempt: i64,
    source: PrivateCaSignerClientError,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    match private_acme_signer_call::finish_private_acme_signer_call(
        pool,
        admission_id,
        attempt,
        PrivateAcmeSignerCallOutcome::OutcomeUnknown(source.code().to_owned()),
    )
    .await
    {
        Ok(PrivateAcmeSignerCallState::OutcomeUnknown { .. }) => {
            Err(PrivateAcmeSignerCallError::OutcomeUnknown {
                admission_id: admission_id.to_owned(),
                attempt,
                source,
            })
        }
        Ok(state) => Err(persisted_unresolved(state, None)),
        Err(error) => Err(PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id: admission_id.to_owned(),
            attempt,
            state: "persistence_unknown",
            source: Some(error),
        }),
    }
}

fn replay_saved_state(
    state: PrivateAcmeSignerCallState,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    match state {
        PrivateAcmeSignerCallState::Completed {
            admission_id,
            result,
            ..
        } => Ok(AcmeFinalizeSignerResponse::Completed {
            admission_id,
            result,
        }),
        PrivateAcmeSignerCallState::Rejected {
            admission_id, code, ..
        } => Ok(AcmeFinalizeSignerResponse::Rejected { admission_id, code }),
        unresolved => Err(persisted_unresolved(unresolved, None)),
    }
}

fn persisted_unresolved(
    state: PrivateAcmeSignerCallState,
    source: Option<anyhow::Error>,
) -> PrivateAcmeSignerCallError {
    match state {
        PrivateAcmeSignerCallState::InFlight {
            admission_id,
            attempt,
        } => PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id,
            attempt,
            state: "in_flight",
            source,
        },
        PrivateAcmeSignerCallState::NotSent {
            admission_id,
            attempt,
            ..
        } => PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id,
            attempt,
            state: "not_sent",
            source,
        },
        PrivateAcmeSignerCallState::OutcomeUnknown {
            admission_id,
            attempt,
            ..
        } => PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id,
            attempt,
            state: "outcome_unknown",
            source,
        },
        PrivateAcmeSignerCallState::Completed {
            admission_id,
            attempt,
            ..
        } => PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id,
            attempt,
            state: "completed",
            source,
        },
        PrivateAcmeSignerCallState::Rejected {
            admission_id,
            attempt,
            ..
        } => PrivateAcmeSignerCallError::PersistedUnresolved {
            admission_id,
            attempt,
            state: "rejected",
            source,
        },
    }
}

fn definitely_not_sent(error: &PrivateCaSignerClientError) -> bool {
    match error {
        PrivateCaSignerClientError::Connect(_) => true,
        PrivateCaSignerClientError::Protocol(error) => matches!(
            error,
            SignerIpcError::PeerIdentityMismatch { .. }
                | SignerIpcError::PeerIdentityUnavailable(_)
                | SignerIpcError::PeerIdentityUnsupported
                | SignerIpcError::PeerIdentityAllowlistEmpty
        ),
        PrivateCaSignerClientError::Read(_)
        | PrivateCaSignerClientError::Write(_)
        | PrivateCaSignerClientError::Timeout
        | PrivateCaSignerClientError::InvalidResult(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_ca_signer::SignerBoundaryError;

    #[test]
    fn only_pre_send_connect_and_peer_failures_are_safe_to_retry() {
        let connect = PrivateCaSignerClientError::Connect(SignerIpcError::Connect(
            std::io::Error::new(std::io::ErrorKind::NotFound, "test socket"),
        ));
        let mismatch = PrivateCaSignerClientError::Protocol(SignerIpcError::PeerIdentityMismatch {
            expected: 10,
            actual: 11,
        });
        let timeout = PrivateCaSignerClientError::Timeout;
        let read = PrivateCaSignerClientError::Read(SignerIpcError::Read(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "test close",
        )));
        let invalid = PrivateCaSignerClientError::InvalidResult(SignerBoundaryError::InvalidDigest);

        assert!(definitely_not_sent(&connect));
        assert!(definitely_not_sent(&mismatch));
        assert!(!definitely_not_sent(&timeout));
        assert!(!definitely_not_sent(&read));
        assert!(!definitely_not_sent(&invalid));
    }
}
