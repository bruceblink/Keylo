//! Explicit read-only recovery of an unresolved ACME signer call.

use std::{error::Error, fmt};

use sqlx::PgPool;

use crate::{
    db::private_acme_signer_call::{
        self, PrivateAcmeSignerCallState, PrivateAcmeSignerRecoveryClaim,
    },
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_acme_signer::AcmeFinalizeSignerResponse,
    private_acme_signer_ipc::AcmeFinalizeSignerResultLookup,
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
};

/// A query can resolve a call or report that its result is not available yet.
/// None of these outcomes sends another signing request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeFinalizeSignerRecoveryResult {
    Recovered(AcmeFinalizeSignerResponse),
    NotFound { admission_id: String, attempt: i64 },
    Pending { admission_id: String, attempt: i64 },
    NotSent { admission_id: String, attempt: i64 },
}

/// A failed query or uncertain database commit never authorizes a new sign.
#[derive(Debug)]
pub enum PrivateAcmeSignerRecoveryError {
    Admission(anyhow::Error),
    Query {
        admission_id: String,
        attempt: i64,
        source: PrivateCaSignerClientError,
    },
    Persistence {
        admission_id: String,
        attempt: i64,
        source: anyhow::Error,
    },
}

impl PrivateAcmeSignerRecoveryError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Admission(_) => "private_acme_signer_recovery_admission",
            Self::Query { .. } => "private_acme_signer_result_query_failed",
            Self::Persistence { .. } => "private_acme_signer_result_persistence_unknown",
        }
    }

    /// Retrying the read-only lookup cannot submit a signing request.
    pub const fn safe_to_query_again(&self) -> bool {
        matches!(self, Self::Query { .. } | Self::Persistence { .. })
    }
}

impl fmt::Display for PrivateAcmeSignerRecoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateAcmeSignerRecoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(error) | Self::Persistence { source: error, .. } => {
                Some(error.as_ref())
            }
            Self::Query { source, .. } => Some(source),
        }
    }
}

/// Revalidate the live admission, query the protected signer, and save only a
/// matching terminal result. Database locks are released before the query.
pub async fn recover_acme_finalize_signer_result(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    client: &PrivateCaSignerClient,
) -> Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError> {
    let claim = private_acme_signer_call::prepare_private_acme_signer_result_query(
        pool,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await
    .map_err(PrivateAcmeSignerRecoveryError::Admission)?;
    match claim {
        PrivateAcmeSignerRecoveryClaim::Existing(state) => existing_result(state),
        PrivateAcmeSignerRecoveryClaim::Query { policy, attempt } => {
            query_and_store(pool, client, *policy, attempt).await
        }
    }
}

/// Recover a D3-C issue receipt through the certificate signer protocol.
pub async fn recover_acme_finalize_certificate_result(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    client: &PrivateCaSignerClient,
) -> Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError> {
    let claim = private_acme_signer_call::prepare_private_acme_signer_result_query(
        pool,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await
    .map_err(PrivateAcmeSignerRecoveryError::Admission)?;
    match claim {
        PrivateAcmeSignerRecoveryClaim::Existing(state) => existing_result(state),
        PrivateAcmeSignerRecoveryClaim::Query { policy, attempt } => {
            let admission_id = policy.admission_id().to_owned();
            let lookup = client
                .query_acme_certificate_result(&policy, attempt)
                .await
                .map_err(|source| PrivateAcmeSignerRecoveryError::Query {
                    admission_id,
                    attempt,
                    source,
                })?;
            store_lookup(pool, &policy, attempt, lookup).await
        }
    }
}

async fn query_and_store(
    pool: &PgPool,
    client: &PrivateCaSignerClient,
    policy: crate::private_acme_signer::AcmeFinalizeSignerPolicy,
    attempt: i64,
) -> Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError> {
    let admission_id = policy.admission_id().to_owned();
    let lookup = client
        .query_acme_finalize_result(&policy, attempt)
        .await
        .map_err(|source| PrivateAcmeSignerRecoveryError::Query {
            admission_id: admission_id.clone(),
            attempt,
            source,
        })?;
    store_lookup(pool, &policy, attempt, lookup).await
}

async fn store_lookup(
    pool: &PgPool,
    policy: &crate::private_acme_signer::AcmeFinalizeSignerPolicy,
    attempt: i64,
    lookup: AcmeFinalizeSignerResultLookup,
) -> Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError> {
    let admission_id = policy.admission_id().to_owned();
    match lookup {
        AcmeFinalizeSignerResultLookup::NotFound {
            admission_id,
            attempt,
        } => Ok(AcmeFinalizeSignerRecoveryResult::NotFound {
            admission_id,
            attempt,
        }),
        AcmeFinalizeSignerResultLookup::Pending {
            admission_id,
            attempt,
        } => Ok(AcmeFinalizeSignerRecoveryResult::Pending {
            admission_id,
            attempt,
        }),
        AcmeFinalizeSignerResultLookup::Response(verified) => {
            let state = private_acme_signer_call::record_private_acme_signer_recovery(
                pool, policy, attempt, verified,
            )
            .await
            .map_err(|source| PrivateAcmeSignerRecoveryError::Persistence {
                admission_id,
                attempt,
                source,
            })?;
            existing_result(state)
        }
    }
}

fn existing_result(
    state: PrivateAcmeSignerCallState,
) -> Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError> {
    match state {
        PrivateAcmeSignerCallState::Completed {
            admission_id,
            result,
            ..
        } => Ok(AcmeFinalizeSignerRecoveryResult::Recovered(
            AcmeFinalizeSignerResponse::Completed {
                admission_id,
                result,
            },
        )),
        PrivateAcmeSignerCallState::Rejected {
            admission_id, code, ..
        } => Ok(AcmeFinalizeSignerRecoveryResult::Recovered(
            AcmeFinalizeSignerResponse::Rejected { admission_id, code },
        )),
        PrivateAcmeSignerCallState::NotSent {
            admission_id,
            attempt,
            ..
        } => Ok(AcmeFinalizeSignerRecoveryResult::NotSent {
            admission_id,
            attempt,
        }),
        PrivateAcmeSignerCallState::InFlight {
            admission_id,
            attempt,
        }
        | PrivateAcmeSignerCallState::OutcomeUnknown {
            admission_id,
            attempt,
            ..
        } => Ok(AcmeFinalizeSignerRecoveryResult::Pending {
            admission_id,
            attempt,
        }),
    }
}
