//! Conservative execution classification for an ACME admission-bound signer.

use std::{error::Error, fmt};

use sqlx::PgPool;

use crate::{
    private_acme_finalize::VerifiedAcmeFinalizeCsr,
    private_acme_signer::AcmeFinalizeSignerResponse,
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
    private_ca_signer_ipc::SignerIpcError,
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
        source: PrivateCaSignerClientError,
    },
}

impl PrivateAcmeSignerCallError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Admission(_) => "private_acme_signer_admission_preflight",
            Self::NotSent { .. } => "private_acme_signer_request_not_sent",
            Self::OutcomeUnknown { .. } => "private_acme_signer_outcome_unknown",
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
            Self::NotSent { admission_id, .. } | Self::OutcomeUnknown { admission_id, .. } => {
                Some(admission_id)
            }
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
        }
    }
}

/// Reload and validate live admission state before opening the protected
/// signer socket. A timeout or interrupted response remains outcome-unknown.
pub async fn execute_acme_finalize_signing(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    csr: &VerifiedAcmeFinalizeCsr,
    client: &PrivateCaSignerClient,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    let policy = crate::db::private_acme_finalize::prepare_private_acme_signer_policy(
        pool,
        trust_domain_id,
        account_id,
        order_id,
        csr,
    )
    .await
    .map_err(PrivateAcmeSignerCallError::Admission)?;
    let admission_id = policy.admission_id().to_owned();
    match client.sign_acme_finalize(&policy).await {
        Ok(response) => Ok(response),
        Err(source) if definitely_not_sent(&source) => Err(PrivateAcmeSignerCallError::NotSent {
            admission_id,
            source,
        }),
        Err(source) => Err(PrivateAcmeSignerCallError::OutcomeUnknown {
            admission_id,
            source,
        }),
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
