//! Typed client boundary for the public-material private CA CRL signer IPC.
//!
//! The client delegates the Unix socket exchange and timeout to
//! [`private_ca_crl_signer_ipc::sign_once_with_timeout`]. It accepts only the
//! validated CRL signer request/response types and does not execute a signer,
//! read credentials, or persist public CRL material.

use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::private_ca_crl_signer_ipc::{
    self, CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponse,
};

/// Stable client error codes.
pub const PRIVATE_CA_CRL_SIGNER_CLIENT_CONNECT: &str = "private_ca_crl_signer_client_connect";
pub const PRIVATE_CA_CRL_SIGNER_CLIENT_READ: &str = "private_ca_crl_signer_client_read";
pub const PRIVATE_CA_CRL_SIGNER_CLIENT_WRITE: &str = "private_ca_crl_signer_client_write";
pub const PRIVATE_CA_CRL_SIGNER_CLIENT_TIMEOUT: &str = "private_ca_crl_signer_client_timeout";
pub const PRIVATE_CA_CRL_SIGNER_CLIENT_RESULT_INVALID: &str =
    "private_ca_crl_signer_client_result_invalid";
pub const PRIVATE_CA_CRL_SIGNER_CLIENT_PROTOCOL: &str = "private_ca_crl_signer_client_protocol";

/// Errors returned by the CRL signer client boundary.
///
/// Connection, stream I/O and timeout failures are retryable infrastructure
/// failures. An invalid signer response and other IPC protocol failures are
/// permanent and must not be retried automatically.
#[derive(Debug)]
pub enum PrivateCaCrlSignerClientError {
    Connect(CrlSignerIpcError),
    Read(CrlSignerIpcError),
    Write(CrlSignerIpcError),
    Timeout,
    InvalidResult(CrlSignerIpcError),
    Protocol(CrlSignerIpcError),
}

impl PrivateCaCrlSignerClientError {
    /// Return the stable code suitable for logs or scheduler error metadata.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Connect(_) => PRIVATE_CA_CRL_SIGNER_CLIENT_CONNECT,
            Self::Read(_) => PRIVATE_CA_CRL_SIGNER_CLIENT_READ,
            Self::Write(_) => PRIVATE_CA_CRL_SIGNER_CLIENT_WRITE,
            Self::Timeout => PRIVATE_CA_CRL_SIGNER_CLIENT_TIMEOUT,
            Self::InvalidResult(_) => PRIVATE_CA_CRL_SIGNER_CLIENT_RESULT_INVALID,
            Self::Protocol(_) => PRIVATE_CA_CRL_SIGNER_CLIENT_PROTOCOL,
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

impl fmt::Display for PrivateCaCrlSignerClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlSignerClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Connect(error)
            | Self::Read(error)
            | Self::Write(error)
            | Self::InvalidResult(error)
            | Self::Protocol(error) => Some(error),
            Self::Timeout => None,
        }
    }
}

/// A configured client for one protected Unix CRL signer socket.
#[derive(Clone, Debug)]
pub struct PrivateCaCrlSignerClient {
    socket_path: PathBuf,
    timeout: Duration,
    peer_uid: Option<u32>,
}

impl PrivateCaCrlSignerClient {
    /// Construct a client for one protected Unix signer socket.
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
            peer_uid: None,
        }
    }

    /// Construct a client that verifies the connected CRL signer peer's
    /// effective user ID before sending each request.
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

    /// Exchange one bounded public CRL request/response pair.
    pub async fn sign(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, PrivateCaCrlSignerClientError> {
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
        request: &CrlSignerIpcRequest,
        expected_uid: u32,
    ) -> Result<CrlSignerIpcResponse, PrivateCaCrlSignerClientError> {
        sign_once_with_timeout_for_user(&self.socket_path, request, expected_uid, self.timeout)
            .await
    }

    /// Exchange one request using the UID configured by
    /// [`Self::new_with_peer_uid`].
    #[cfg(unix)]
    pub async fn sign_with_configured_peer_uid(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, PrivateCaCrlSignerClientError> {
        self.sign(request).await
    }

    /// Alias that makes the one-shot behavior explicit at call sites.
    pub async fn sign_once(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, PrivateCaCrlSignerClientError> {
        self.sign(request).await
    }
}

/// Connect to the signer socket and exchange one bounded public CRL result
/// with a total asynchronous timeout.
pub async fn sign_once_with_timeout<P: AsRef<Path>>(
    socket_path: P,
    request: &CrlSignerIpcRequest,
    timeout: Duration,
) -> Result<CrlSignerIpcResponse, PrivateCaCrlSignerClientError> {
    private_ca_crl_signer_ipc::sign_once_with_timeout(socket_path, request, timeout)
        .await
        .map_err(classify_ipc_error)
}

/// Connect to the CRL signer socket, verify its Unix peer UID, and exchange
/// one bounded public result with a total asynchronous timeout.
#[cfg(unix)]
pub async fn sign_once_with_timeout_for_user<P: AsRef<Path>>(
    socket_path: P,
    request: &CrlSignerIpcRequest,
    expected_uid: u32,
    timeout: Duration,
) -> Result<CrlSignerIpcResponse, PrivateCaCrlSignerClientError> {
    private_ca_crl_signer_ipc::sign_once_with_timeout_for_user(
        socket_path,
        request,
        expected_uid,
        timeout,
    )
    .await
    .map_err(classify_ipc_error)
}

fn classify_ipc_error(error: CrlSignerIpcError) -> PrivateCaCrlSignerClientError {
    match error {
        CrlSignerIpcError::Connect(_) => PrivateCaCrlSignerClientError::Connect(error),
        CrlSignerIpcError::Read(_) => PrivateCaCrlSignerClientError::Read(error),
        CrlSignerIpcError::Write(_) => PrivateCaCrlSignerClientError::Write(error),
        CrlSignerIpcError::Timeout => PrivateCaCrlSignerClientError::Timeout,
        CrlSignerIpcError::ResponseInvalid(_) => {
            PrivateCaCrlSignerClientError::InvalidResult(error)
        }
        other => PrivateCaCrlSignerClientError::Protocol(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_and_retry_policy_are_stable() {
        let connect = PrivateCaCrlSignerClientError::Connect(CrlSignerIpcError::Connect(
            std::io::Error::new(std::io::ErrorKind::NotFound, "missing socket"),
        ));
        assert_eq!(connect.code(), PRIVATE_CA_CRL_SIGNER_CLIENT_CONNECT);
        assert!(connect.is_retryable());
        assert_eq!(
            PrivateCaCrlSignerClientError::Timeout.code(),
            PRIVATE_CA_CRL_SIGNER_CLIENT_TIMEOUT
        );
        assert!(PrivateCaCrlSignerClientError::Timeout.is_retryable());
        let invalid = PrivateCaCrlSignerClientError::InvalidResult(
            CrlSignerIpcError::ResponseInvalid("invalid response"),
        );
        assert_eq!(invalid.code(), PRIVATE_CA_CRL_SIGNER_CLIENT_RESULT_INVALID);
        assert!(!invalid.is_retryable());
    }
}
