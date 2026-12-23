//! Length-delimited metadata IPC for the private CA signer.
//!
//! The wire protocol carries only the fields already accepted by
//! [`CertificateSignRequest`] and [`CertificateSignResult`]. It does not carry
//! certificates, private keys, CSR bytes, or signer credentials.

use std::{error::Error, fmt, io, path::Path, sync::Arc, time::Duration};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::watch,
    time::timeout,
};

use crate::private_ca_signer::{
    CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner, SignerBoundaryError,
};

/// Maximum JSON payload size for one request or response frame.
pub const MAX_FRAME_BYTES: usize = 16 * 1024;

/// Errors returned by the metadata-only signer IPC boundary.
///
/// Display strings are stable machine-readable categories. Underlying I/O and
/// JSON errors remain available through [`Error::source`] for local diagnosis,
/// but are not included in the public error string.
#[derive(Debug)]
pub enum SignerIpcError {
    Bind(io::Error),
    Accept(io::Error),
    Connect(io::Error),
    Read(io::Error),
    Write(io::Error),
    SocketPathOccupied,
    SocketOwnerMismatch,
    SocketPermission(io::Error),
    SocketParentNotDirectory,
    SocketParentOwnerMismatch,
    SocketParentPermission,
    PeerIdentityUnavailable(io::Error),
    PeerIdentityUnsupported,
    PeerIdentityAllowlistEmpty,
    PeerIdentityMismatch { expected: u32, actual: u32 },
    Timeout,
    FrameTooLarge,
    FrameLengthInvalid,
    Encode(serde_json::Error),
    Decode(serde_json::Error),
    InvalidRequest(SignerBoundaryError),
    InvalidResult(SignerBoundaryError),
    Signer(SignerBoundaryError),
}

/// Descriptive alias for callers that prefer the longer boundary name.
pub type PrivateCaSignerIpcError = SignerIpcError;

impl fmt::Display for SignerIpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(_) => formatter.write_str("private_ca_signer_ipc_bind"),
            Self::Accept(_) => formatter.write_str("private_ca_signer_ipc_accept"),
            Self::Connect(_) => formatter.write_str("private_ca_signer_ipc_connect"),
            Self::Read(_) => formatter.write_str("private_ca_signer_ipc_read"),
            Self::Write(_) => formatter.write_str("private_ca_signer_ipc_write"),
            Self::SocketPathOccupied => {
                formatter.write_str("private_ca_signer_ipc_socket_path_occupied")
            }
            Self::SocketOwnerMismatch => {
                formatter.write_str("private_ca_signer_ipc_socket_owner_mismatch")
            }
            Self::SocketPermission(_) => {
                formatter.write_str("private_ca_signer_ipc_socket_permission")
            }
            Self::SocketParentNotDirectory => {
                formatter.write_str("private_ca_signer_ipc_socket_parent_not_directory")
            }
            Self::SocketParentOwnerMismatch => {
                formatter.write_str("private_ca_signer_ipc_socket_parent_owner_mismatch")
            }
            Self::SocketParentPermission => {
                formatter.write_str("private_ca_signer_ipc_socket_parent_permission")
            }
            Self::PeerIdentityUnavailable(_) => {
                formatter.write_str("private_ca_signer_ipc_peer_identity_unavailable")
            }
            Self::PeerIdentityUnsupported => {
                formatter.write_str("private_ca_signer_ipc_peer_identity_unsupported")
            }
            Self::PeerIdentityAllowlistEmpty => {
                formatter.write_str("private_ca_signer_ipc_peer_identity_allowlist_empty")
            }
            Self::PeerIdentityMismatch { .. } => {
                formatter.write_str("private_ca_signer_ipc_peer_identity_mismatch")
            }
            Self::Timeout => formatter.write_str("private_ca_signer_ipc_timeout"),
            Self::FrameTooLarge => formatter.write_str("private_ca_signer_ipc_frame_too_large"),
            Self::FrameLengthInvalid => {
                formatter.write_str("private_ca_signer_ipc_frame_length_invalid")
            }
            Self::Encode(_) => formatter.write_str("private_ca_signer_ipc_encode"),
            Self::Decode(_) => formatter.write_str("private_ca_signer_ipc_decode"),
            Self::InvalidRequest(error) => {
                write!(formatter, "private_ca_signer_ipc_request_invalid:{error}")
            }
            Self::InvalidResult(error) => {
                write!(formatter, "private_ca_signer_ipc_result_invalid:{error}")
            }
            Self::Signer(error) => write!(formatter, "private_ca_signer_ipc_signer:{error}"),
        }
    }
}

impl Error for SignerIpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Bind(error)
            | Self::Accept(error)
            | Self::Connect(error)
            | Self::Read(error)
            | Self::Write(error)
            | Self::SocketPermission(error)
            | Self::PeerIdentityUnavailable(error) => Some(error),
            Self::Encode(error) | Self::Decode(error) => Some(error),
            Self::InvalidRequest(error) | Self::InvalidResult(error) | Self::Signer(error) => {
                Some(error)
            }
            Self::SocketPathOccupied
            | Self::SocketOwnerMismatch
            | Self::SocketParentNotDirectory
            | Self::SocketParentOwnerMismatch
            | Self::SocketParentPermission
            | Self::PeerIdentityUnsupported
            | Self::PeerIdentityAllowlistEmpty
            | Self::PeerIdentityMismatch { .. }
            | Self::Timeout => None,
            Self::FrameTooLarge | Self::FrameLengthInvalid => None,
        }
    }
}

/// Bind a signer Unix socket with private owner-only permissions.
///
/// The parent directory must already exist, be owned by the current effective
/// user, and grant no group/other permissions. An existing path is removed
/// only when it is an owner-matching Unix socket. Regular files, directories,
/// symlinks, and sockets owned by another user fail closed. The listener is
/// discarded if the socket cannot be set and rechecked at mode `0600`; this
/// function does not authenticate the peer or eliminate all filesystem races
/// outside the protected parent directory.
#[cfg(unix)]
pub fn bind_private_socket(path: &Path) -> Result<UnixListener, SignerIpcError> {
    validate_socket_parent(path)?;
    remove_owned_stale_socket(path)?;
    let listener = UnixListener::bind(path).map_err(SignerIpcError::Bind)?;
    if let Err(error) = set_and_verify_socket_permissions(path) {
        drop(listener);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

#[cfg(unix)]
fn validate_socket_parent(path: &Path) -> Result<(), SignerIpcError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(SignerIpcError::SocketParentNotDirectory)?;
    let metadata = std::fs::symlink_metadata(parent).map_err(SignerIpcError::Bind)?;
    if !metadata.file_type().is_dir() {
        return Err(SignerIpcError::SocketParentNotDirectory);
    }
    if metadata.uid() != current_user_id() {
        return Err(SignerIpcError::SocketParentOwnerMismatch);
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(SignerIpcError::SocketParentPermission);
    }
    Ok(())
}

#[cfg(unix)]
fn remove_owned_stale_socket(path: &Path) -> Result<(), SignerIpcError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(SignerIpcError::Bind(error)),
    };
    if !metadata.file_type().is_socket() {
        return Err(SignerIpcError::SocketPathOccupied);
    }
    if metadata.uid() != current_user_id() {
        return Err(SignerIpcError::SocketOwnerMismatch);
    }
    std::fs::remove_file(path).map_err(SignerIpcError::Bind)
}

#[cfg(unix)]
fn set_and_verify_socket_permissions(path: &Path) -> Result<(), SignerIpcError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(SignerIpcError::SocketPermission)?;
    let metadata = std::fs::symlink_metadata(path).map_err(SignerIpcError::SocketPermission)?;
    if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(SignerIpcError::SocketPermission(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "signer socket permissions were not set to 0600",
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn current_user_id() -> u32 {
    // `geteuid` has no unsafe preconditions and is used only for stale socket
    // ownership comparison before removing a filesystem entry.
    unsafe { libc::geteuid() }
}

/// JSON representation of [`CertificateSignRequest`].
///
/// Fields are public so a separate signer process can use this DTO in its own
/// transport adapter. Every received value is rebuilt through
/// [`CertificateSignRequest::new`] before it reaches a signer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateSignRequestWire {
    pub trust_domain: String,
    pub profile_id: String,
    pub order_id: String,
    pub subject: String,
    pub public_key_sha256: String,
}

/// JSON representation of [`CertificateSignResult`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateSignResultWire {
    pub serial_number: String,
    pub certificate_sha256: String,
}

/// Short aliases for the wire DTO names.
pub type SignRequestWire = CertificateSignRequestWire;
pub type SignResultWire = CertificateSignResultWire;

impl CertificateSignRequestWire {
    /// Copy a validated request into its JSON representation.
    pub fn from_request(request: &CertificateSignRequest) -> Self {
        Self {
            trust_domain: request.trust_domain().to_owned(),
            profile_id: request.profile_id().to_owned(),
            order_id: request.order_id().to_owned(),
            subject: request.subject().to_owned(),
            public_key_sha256: request.public_key_sha256().to_owned(),
        }
    }

    /// Rebuild a request through its validating constructor.
    pub fn into_request(self) -> Result<CertificateSignRequest, SignerBoundaryError> {
        CertificateSignRequest::new(
            &self.trust_domain,
            &self.profile_id,
            &self.order_id,
            &self.subject,
            &self.public_key_sha256,
        )
    }
}

impl From<&CertificateSignRequest> for CertificateSignRequestWire {
    fn from(request: &CertificateSignRequest) -> Self {
        Self::from_request(request)
    }
}

impl CertificateSignResultWire {
    /// Copy a validated result into its JSON representation.
    pub fn from_result(result: &CertificateSignResult) -> Self {
        Self {
            serial_number: result.serial_number().to_owned(),
            certificate_sha256: result.certificate_sha256().to_owned(),
        }
    }

    /// Rebuild a result through its validating constructor.
    pub fn into_result(self) -> Result<CertificateSignResult, SignerBoundaryError> {
        CertificateSignResult::new(&self.serial_number, &self.certificate_sha256)
    }
}

impl From<&CertificateSignResult> for CertificateSignResultWire {
    fn from(result: &CertificateSignResult) -> Self {
        Self::from_result(result)
    }
}

/// Accept one connection, process exactly one request, and return one result.
///
/// The listener remains owned by the caller so it can explicitly decide how
/// many requests to serve and how the signer task shuts down.
pub async fn serve_one(
    listener: &UnixListener,
    signer: Arc<dyn RestrictedCertificateSigner>,
) -> Result<(), SignerIpcError> {
    let (stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    serve_stream(stream, signer).await
}

/// Serve sequential signer requests until the shutdown receiver is set.
///
/// Each connection is isolated: malformed frames, signer rejections, and
/// write failures close only that connection and are logged before the loop
/// accepts the next one. Listener accept failures remain fatal. The caller
/// owns the protected listener and the shutdown sender; no certificates,
/// private keys, or CSR bytes cross this metadata-only loop.
pub async fn serve_until_shutdown(
    listener: &UnixListener,
    signer: Arc<dyn RestrictedCertificateSigner>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), SignerIpcError> {
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(SignerIpcError::Accept)?;
                if let Err(error) = serve_stream(stream, Arc::clone(&signer)).await {
                    tracing::warn!(error = %error, "private CA signer IPC connection failed");
                }
            }
        }
    }
}

/// Accept one connection after verifying its operating-system peer euid.
///
/// This is an opt-in check. The default [`serve_one`] API keeps its existing
/// behavior for callers that already enforce identity through a protected
/// socket directory and service account. On Linux this uses `SO_PEERCRED`; on
/// macOS it uses `getpeereid`. It does not replace filesystem ACLs, sandboxing,
/// or application-level authorization.
#[cfg(unix)]
pub async fn serve_one_for_user(
    listener: &UnixListener,
    expected_uid: u32,
    signer: Arc<dyn RestrictedCertificateSigner>,
) -> Result<(), SignerIpcError> {
    let (stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    verify_peer_uid(&stream, expected_uid)?;
    serve_stream(stream, signer).await
}

/// Accept one connection after verifying its peer euid is in an explicit
/// same-host allowlist. The allowlist must be non-empty. This remains an
/// operating-system identity check; it does not configure filesystem ACLs or
/// authenticate a remote host.
#[cfg(unix)]
pub async fn serve_one_for_users(
    listener: &UnixListener,
    allowed_uids: &[u32],
    signer: Arc<dyn RestrictedCertificateSigner>,
) -> Result<(), SignerIpcError> {
    let expected = allowed_uids
        .first()
        .copied()
        .ok_or(SignerIpcError::PeerIdentityAllowlistEmpty)?;
    let (stream, _) = listener.accept().await.map_err(SignerIpcError::Accept)?;
    let actual = peer_uid(&stream)?;
    if !allowed_uids.contains(&actual) {
        return Err(SignerIpcError::PeerIdentityMismatch { expected, actual });
    }
    serve_stream(stream, signer).await
}

/// Verify an accepted Unix stream belongs to the expected operating-system
/// effective user ID.
#[cfg(unix)]
pub fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<(), SignerIpcError> {
    let actual_uid = peer_uid(stream)?;
    if actual_uid != expected_uid {
        return Err(SignerIpcError::PeerIdentityMismatch {
            expected: expected_uid,
            actual: actual_uid,
        });
    }
    Ok(())
}

pub(crate) async fn serve_stream(
    mut stream: UnixStream,
    signer: Arc<dyn RestrictedCertificateSigner>,
) -> Result<(), SignerIpcError> {
    let request = read_request(&mut stream).await?;
    let result = signer.sign(&request).map_err(SignerIpcError::Signer)?;
    write_result(&mut stream, &result).await
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_uid(stream: &UnixStream) -> Result<u32, SignerIpcError> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(SignerIpcError::PeerIdentityUnavailable(
            io::Error::last_os_error(),
        ));
    }
    if usize::try_from(length).ok() != Some(std::mem::size_of::<libc::ucred>()) {
        return Err(SignerIpcError::PeerIdentityUnavailable(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected SO_PEERCRED length",
        )));
    }
    Ok(credentials.uid)
}

#[cfg(target_os = "macos")]
pub(crate) fn peer_uid(stream: &UnixStream) -> Result<u32, SignerIpcError> {
    let mut effective_uid: libc::uid_t = 0;
    let mut effective_gid: libc::gid_t = 0;
    let result =
        unsafe { libc::getpeereid(stream.as_raw_fd(), &mut effective_uid, &mut effective_gid) };
    if result != 0 {
        return Err(SignerIpcError::PeerIdentityUnavailable(
            io::Error::last_os_error(),
        ));
    }
    Ok(effective_uid)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(crate) fn peer_uid(_stream: &UnixStream) -> Result<u32, SignerIpcError> {
    Err(SignerIpcError::PeerIdentityUnsupported)
}

/// Accept and process one connection with an opt-in total asynchronous timeout.
///
/// The timeout covers listener accept, frame reads, signer invocation and the
/// result write. Dropping the timed-out future releases the accepted stream;
/// the listener remains owned by the caller and can serve another connection.
/// A synchronous signer implementation cannot be interrupted while it is
/// executing; callers must keep that implementation bounded as well.
pub async fn serve_one_with_timeout(
    listener: &UnixListener,
    signer: Arc<dyn RestrictedCertificateSigner>,
    timeout_duration: Duration,
) -> Result<(), SignerIpcError> {
    match timeout(timeout_duration, serve_one(listener, signer)).await {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

/// Connect to a signer socket, send one request, and receive one result.
pub async fn sign_once<P: AsRef<Path>>(
    socket_path: P,
    request: &CertificateSignRequest,
) -> Result<CertificateSignResult, SignerIpcError> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(SignerIpcError::Connect)?;
    sign_once_stream(&mut stream, request).await
}

/// Connect and exchange one request/result pair with an opt-in total timeout.
///
/// A timeout drops the Unix stream and returns a stable error category. The
/// caller owns retry policy and must decide whether a timed-out request can be
/// safely retried for its order.
pub async fn sign_once_with_timeout<P: AsRef<Path>>(
    socket_path: P,
    request: &CertificateSignRequest,
    timeout_duration: Duration,
) -> Result<CertificateSignResult, SignerIpcError> {
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        sign_once_stream(&mut stream, request).await
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

/// Connect and exchange one request/result pair after verifying the Unix
/// peer's effective user ID.
///
/// The identity check runs immediately after connect and before any request
/// frame is written. A peer mismatch is returned as a permanent identity
/// failure; the caller must not retry the request against the same endpoint
/// without changing the identity policy. The timeout covers connect, peer
/// identity lookup, frame I/O and result validation.
#[cfg(unix)]
pub async fn sign_once_with_timeout_for_user<P: AsRef<Path>>(
    socket_path: P,
    request: &CertificateSignRequest,
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<CertificateSignResult, SignerIpcError> {
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(SignerIpcError::Connect)?;
        verify_peer_uid(&stream, expected_uid)?;
        sign_once_stream(&mut stream, request).await
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(SignerIpcError::Timeout),
    }
}

/// Send and receive one request over an already connected signer stream.
pub async fn sign_once_stream(
    stream: &mut UnixStream,
    request: &CertificateSignRequest,
) -> Result<CertificateSignResult, SignerIpcError> {
    let wire_request = CertificateSignRequestWire::from_request(request);
    write_json_frame(stream, &wire_request).await?;
    let wire_result: CertificateSignResultWire = read_json_frame(stream).await?;
    wire_result
        .into_result()
        .map_err(SignerIpcError::InvalidResult)
}

async fn read_request(stream: &mut UnixStream) -> Result<CertificateSignRequest, SignerIpcError> {
    let wire_request: CertificateSignRequestWire = read_json_frame(stream).await?;
    wire_request
        .into_request()
        .map_err(SignerIpcError::InvalidRequest)
}

async fn write_result(
    stream: &mut UnixStream,
    result: &CertificateSignResult,
) -> Result<(), SignerIpcError> {
    let wire_result = CertificateSignResultWire::from_result(result);
    write_json_frame(stream, &wire_result).await
}

async fn read_json_frame<T>(stream: &mut UnixStream) -> Result<T, SignerIpcError>
where
    T: for<'de> Deserialize<'de>,
{
    let payload = read_frame(stream).await?;
    serde_json::from_slice(&payload).map_err(SignerIpcError::Decode)
}

async fn write_json_frame<T>(stream: &mut UnixStream, value: &T) -> Result<(), SignerIpcError>
where
    T: Serialize,
{
    let payload = serde_json::to_vec(value).map_err(SignerIpcError::Encode)?;
    write_frame(stream, &payload).await
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, SignerIpcError> {
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(SignerIpcError::Read)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(SignerIpcError::FrameLengthInvalid);
    }
    if length > MAX_FRAME_BYTES {
        return Err(SignerIpcError::FrameTooLarge);
    }

    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(SignerIpcError::Read)?;
    Ok(payload)
}

async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> Result<(), SignerIpcError> {
    if payload.is_empty() {
        return Err(SignerIpcError::FrameLengthInvalid);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(SignerIpcError::FrameTooLarge);
    }
    let length = u32::try_from(payload.len()).expect("MAX_FRAME_BYTES fits in u32");
    stream
        .write_all(&length.to_be_bytes())
        .await
        .map_err(SignerIpcError::Write)?;
    stream
        .write_all(payload)
        .await
        .map_err(SignerIpcError::Write)
}
