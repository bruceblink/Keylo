//! Typed client boundary for the private CA signer IPC.
//!
//! The legacy signer path exchanges bounded certificate metadata. The D3-C
//! path sends verified CSR DER only to the UID-checked independent CA process
//! and reads back bound receipt and public certificate data. Keylo does not
//! persist CSR bytes or CA private keys.

use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use crate::private_acme_certificate_signer::AcmeFinalizeSignedArtifact;
use crate::private_acme_signer::{AcmeFinalizeSignerPolicy, AcmeFinalizeSignerResponse};
#[cfg(unix)]
use crate::private_acme_signer_ipc::{self, AcmeFinalizeSignerResultLookup};
use crate::private_ca_signer::{
    CertificateSignRequest, CertificateSignResult, SignerBoundaryError,
};
use crate::private_ca_signer_ipc::{self, SignerIpcError};

/// Stable client error codes.
pub const PRIVATE_CA_SIGNER_CLIENT_CONNECT: &str = "private_ca_signer_client_connect";
pub const PRIVATE_CA_SIGNER_CLIENT_READ: &str = "private_ca_signer_client_read";
pub const PRIVATE_CA_SIGNER_CLIENT_WRITE: &str = "private_ca_signer_client_write";
pub const PRIVATE_CA_SIGNER_CLIENT_TIMEOUT: &str = "private_ca_signer_client_timeout";
pub const PRIVATE_CA_SIGNER_CLIENT_RESULT_INVALID: &str = "private_ca_signer_client_result_invalid";
pub const PRIVATE_CA_SIGNER_CLIENT_PROTOCOL: &str = "private_ca_signer_client_protocol";

/// Errors returned by the signer client boundary.
///
/// Connection, stream I/O and timeout failures are retryable infrastructure
/// failures. A malformed or invalid signer result is permanent and is never
/// retried automatically. Other IPC protocol failures are retained as a
/// non-retryable protocol category.
#[derive(Debug)]
pub enum PrivateCaSignerClientError {
    Connect(SignerIpcError),
    Read(SignerIpcError),
    Write(SignerIpcError),
    Timeout,
    InvalidResult(SignerBoundaryError),
    Protocol(SignerIpcError),
}

impl PrivateCaSignerClientError {
    /// Return the stable code suitable for logs or scheduler error metadata.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Connect(_) => PRIVATE_CA_SIGNER_CLIENT_CONNECT,
            Self::Read(_) => PRIVATE_CA_SIGNER_CLIENT_READ,
            Self::Write(_) => PRIVATE_CA_SIGNER_CLIENT_WRITE,
            Self::Timeout => PRIVATE_CA_SIGNER_CLIENT_TIMEOUT,
            Self::InvalidResult(_) => PRIVATE_CA_SIGNER_CLIENT_RESULT_INVALID,
            Self::Protocol(_) => PRIVATE_CA_SIGNER_CLIENT_PROTOCOL,
        }
    }

    /// Whether the caller may retry the request after this failure.
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Connect(_) | Self::Read(_) | Self::Write(_) | Self::Timeout
        )
    }
}

impl fmt::Display for PrivateCaSignerClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaSignerClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Connect(error)
            | Self::Read(error)
            | Self::Write(error)
            | Self::Protocol(error) => Some(error),
            Self::InvalidResult(error) => Some(error),
            Self::Timeout => None,
        }
    }
}

/// A configured client for the legacy and D3-C restricted signer protocols.
#[derive(Clone, Debug)]
pub struct PrivateCaSignerClient {
    socket_path: PathBuf,
    timeout: Duration,
    peer_uid: Option<u32>,
}

impl PrivateCaSignerClient {
    /// Construct a client for one protected Unix signer socket.
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
            peer_uid: None,
        }
    }

    /// Construct a client that verifies the connected signer peer's effective
    /// user ID before sending each request.
    #[cfg(unix)]
    pub fn new_with_peer_uid(
        socket_path: impl Into<PathBuf>,
        timeout: Duration,
        expected_uid: u32,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
            peer_uid: Some(expected_uid),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    pub const fn peer_uid(&self) -> Option<u32> {
        self.peer_uid
    }

    /// Exchange one metadata request/result pair using the configured timeout.
    pub async fn sign(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, PrivateCaSignerClientError> {
        let result = match self.peer_uid {
            Some(expected_uid) => {
                sign_once_with_timeout_for_user(
                    &self.socket_path,
                    request,
                    expected_uid,
                    self.timeout,
                )
                .await
            }
            None => sign_once_with_timeout(&self.socket_path, request, self.timeout).await,
        };
        result
    }

    /// Exchange one request after explicitly checking the expected peer UID.
    /// This allows a client created with [`Self::new`] to opt into the check
    /// for one call without changing its default behavior.
    #[cfg(unix)]
    pub async fn sign_with_peer_uid(
        &self,
        request: &CertificateSignRequest,
        expected_uid: u32,
    ) -> Result<CertificateSignResult, PrivateCaSignerClientError> {
        sign_once_with_timeout_for_user(&self.socket_path, request, expected_uid, self.timeout)
            .await
    }

    /// Exchange one request using the UID configured by
    /// [`Self::new_with_peer_uid`].
    #[cfg(unix)]
    pub async fn sign_with_configured_peer_uid(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, PrivateCaSignerClientError> {
        self.sign(request).await
    }

    /// Send one ACME-specific admission request. This method requires an
    /// explicit configured peer UID and does not use the generic signer wire.
    #[cfg(unix)]
    pub(crate) async fn sign_acme_finalize(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
    ) -> Result<AcmeFinalizeSignerResponse, PrivateCaSignerClientError> {
        let expected_uid = self.peer_uid.ok_or(PrivateCaSignerClientError::Protocol(
            SignerIpcError::PeerIdentityAllowlistEmpty,
        ))?;
        private_acme_signer_ipc::sign_acme_finalize_once_with_timeout_for_user(
            &self.socket_path,
            policy,
            expected_uid,
            self.timeout,
        )
        .await
        .map_err(classify_ipc_error)
    }

    /// Read a previously persisted ACME result without sending a signing request.
    #[cfg(unix)]
    pub(crate) async fn query_acme_finalize_result(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
    ) -> Result<AcmeFinalizeSignerResultLookup, PrivateCaSignerClientError> {
        let expected_uid = self.peer_uid.ok_or(PrivateCaSignerClientError::Protocol(
            SignerIpcError::PeerIdentityAllowlistEmpty,
        ))?;
        private_acme_signer_ipc::query_acme_finalize_result_once_for_user(
            &self.socket_path,
            policy,
            attempt,
            expected_uid,
            self.timeout,
        )
        .await
        .map_err(classify_ipc_error)
    }

    /// Read the D3-C CA process receipt after an uncertain issue response.
    #[cfg(unix)]
    pub(crate) async fn query_acme_certificate_result(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
    ) -> Result<AcmeFinalizeSignerResultLookup, PrivateCaSignerClientError> {
        let expected_uid = self.peer_uid.ok_or(PrivateCaSignerClientError::Protocol(
            SignerIpcError::PeerIdentityAllowlistEmpty,
        ))?;
        crate::private_acme_certificate_signer_ipc::query_acme_certificate_result_once_for_user(
            &self.socket_path,
            policy,
            attempt,
            expected_uid,
            self.timeout,
        )
        .await
        .map_err(classify_ipc_error)
    }

    /// Issue one admission-bound ACME CSR in the D3-C restricted operation.
    #[cfg(unix)]
    pub(crate) async fn issue_acme_certificate(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        csr_der: &[u8],
    ) -> Result<AcmeFinalizeSignerResponse, PrivateCaSignerClientError> {
        let expected_uid = self.peer_uid.ok_or(PrivateCaSignerClientError::Protocol(
            SignerIpcError::PeerIdentityAllowlistEmpty,
        ))?;
        crate::private_acme_certificate_signer_ipc::issue_acme_certificate_once_for_user(
            &self.socket_path,
            policy,
            attempt,
            csr_der,
            expected_uid,
            self.timeout,
        )
        .await
        .map_err(classify_ipc_error)
    }

    /// Retrieve only the public certificate artifact bound to a saved receipt.
    #[cfg(unix)]
    pub(crate) async fn query_acme_certificate_artifact(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
        receipt_leaf_sha256: &str,
    ) -> Result<Option<AcmeFinalizeSignedArtifact>, PrivateCaSignerClientError> {
        let expected_uid = self.peer_uid.ok_or(PrivateCaSignerClientError::Protocol(
            SignerIpcError::PeerIdentityAllowlistEmpty,
        ))?;
        crate::private_acme_certificate_signer_ipc::query_acme_certificate_artifact_once_for_user(
            &self.socket_path,
            policy,
            attempt,
            receipt_leaf_sha256,
            expected_uid,
            self.timeout,
        )
        .await
        .map_err(classify_ipc_error)
    }

    /// Alias that makes the one-shot behavior explicit at call sites.
    pub async fn sign_once(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, PrivateCaSignerClientError> {
        self.sign(request).await
    }
}

/// Connect to the signer socket and exchange one metadata-only result with a
/// total asynchronous timeout.
pub async fn sign_once_with_timeout<P: AsRef<Path>>(
    socket_path: P,
    request: &CertificateSignRequest,
    timeout: Duration,
) -> Result<CertificateSignResult, PrivateCaSignerClientError> {
    private_ca_signer_ipc::sign_once_with_timeout(socket_path, request, timeout)
        .await
        .map_err(classify_ipc_error)
}

/// Connect to the signer socket, verify its Unix peer UID, and exchange one
/// metadata-only result with a total asynchronous timeout.
#[cfg(unix)]
pub async fn sign_once_with_timeout_for_user<P: AsRef<Path>>(
    socket_path: P,
    request: &CertificateSignRequest,
    expected_uid: u32,
    timeout: Duration,
) -> Result<CertificateSignResult, PrivateCaSignerClientError> {
    private_ca_signer_ipc::sign_once_with_timeout_for_user(
        socket_path,
        request,
        expected_uid,
        timeout,
    )
    .await
    .map_err(classify_ipc_error)
}

fn classify_ipc_error(error: SignerIpcError) -> PrivateCaSignerClientError {
    match error {
        SignerIpcError::Connect(_) => PrivateCaSignerClientError::Connect(error),
        SignerIpcError::Read(_) => PrivateCaSignerClientError::Read(error),
        SignerIpcError::Write(_) => PrivateCaSignerClientError::Write(error),
        SignerIpcError::Timeout => PrivateCaSignerClientError::Timeout,
        SignerIpcError::InvalidResult(error) => PrivateCaSignerClientError::InvalidResult(error),
        other => PrivateCaSignerClientError::Protocol(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_and_retry_policy_are_stable() {
        let connect = PrivateCaSignerClientError::Connect(SignerIpcError::Connect(
            std::io::Error::new(std::io::ErrorKind::NotFound, "missing socket"),
        ));
        assert_eq!(connect.code(), PRIVATE_CA_SIGNER_CLIENT_CONNECT);
        assert!(connect.is_retryable());
        assert_eq!(
            PrivateCaSignerClientError::Timeout.code(),
            PRIVATE_CA_SIGNER_CLIENT_TIMEOUT
        );
        assert!(PrivateCaSignerClientError::Timeout.is_retryable());
        let invalid = PrivateCaSignerClientError::InvalidResult(SignerBoundaryError::InvalidDigest);
        assert_eq!(invalid.code(), PRIVATE_CA_SIGNER_CLIENT_RESULT_INVALID);
        assert!(!invalid.is_retryable());
    }
}
