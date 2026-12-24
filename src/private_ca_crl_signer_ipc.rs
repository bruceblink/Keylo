//! Bounded Unix IPC for a CRL signer result.
//!
//! The protocol carries only public revocation metadata, public CRL DER and
//! public issuer certificate DER. It does not execute a signer, read a key,
//! persist bytes, or accept PEM/CSR material. Callers must bind the response
//! with `bind_verified_crl_signer_result` before using it.

use std::{collections::BTreeSet, error::Error, fmt, io, path::Path, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::watch,
    time::timeout,
};

use crate::private_ca_crl_artifact::CrlArtifactMetadata;
use crate::private_ca_crl_signer::{
    CrlSignerResult, MAX_CRL_SIGNER_DER_BYTES, MAX_CRL_SIGNER_ENTRY_COUNT,
    MAX_CRL_SIGNER_ISSUER_DER_BYTES,
};

/// Maximum JSON frame size for a CRL, issuer and optional root certificate.
pub const MAX_CRL_SIGNER_IPC_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of serials accepted in one request.
pub const MAX_CRL_SIGNER_IPC_SERIALS: usize = 16_384;
/// Maximum UTF-8 byte length of one serial and the trust-domain identifier.
pub const MAX_CRL_SIGNER_IPC_TEXT_BYTES: usize = 255;

const REQUEST_INVALID: &str = "private_ca_crl_signer_ipc_request_invalid";
const RESPONSE_INVALID: &str = "private_ca_crl_signer_ipc_response_invalid";

#[derive(Debug)]
pub enum CrlSignerIpcError {
    Bind(io::Error),
    Accept(io::Error),
    Connect(io::Error),
    Read(io::Error),
    Write(io::Error),
    Encode(serde_json::Error),
    Decode(serde_json::Error),
    FrameTooLarge,
    FrameLengthInvalid,
    RequestInvalid(&'static str),
    ResponseInvalid(&'static str),
    Peer(crate::private_ca_signer_ipc::SignerIpcError),
    Timeout,
    Responder(&'static str),
}

impl fmt::Display for CrlSignerIpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(_) => formatter.write_str("private_ca_crl_signer_ipc_bind"),
            Self::Accept(_) => formatter.write_str("private_ca_crl_signer_ipc_accept"),
            Self::Connect(_) => formatter.write_str("private_ca_crl_signer_ipc_connect"),
            Self::Read(_) => formatter.write_str("private_ca_crl_signer_ipc_read"),
            Self::Write(_) => formatter.write_str("private_ca_crl_signer_ipc_write"),
            Self::Encode(_) => formatter.write_str("private_ca_crl_signer_ipc_encode"),
            Self::Decode(_) => formatter.write_str("private_ca_crl_signer_ipc_decode"),
            Self::FrameTooLarge => formatter.write_str("private_ca_crl_signer_ipc_frame_too_large"),
            Self::FrameLengthInvalid => {
                formatter.write_str("private_ca_crl_signer_ipc_frame_length_invalid")
            }
            Self::RequestInvalid(_) => formatter.write_str(REQUEST_INVALID),
            Self::ResponseInvalid(_) => formatter.write_str(RESPONSE_INVALID),
            Self::Peer(error) => write!(formatter, "{error}"),
            Self::Timeout => formatter.write_str("private_ca_crl_signer_ipc_timeout"),
            Self::Responder(code) => {
                write!(formatter, "private_ca_crl_signer_ipc_responder:{code}")
            }
        }
    }
}

impl Error for CrlSignerIpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Bind(error)
            | Self::Accept(error)
            | Self::Connect(error)
            | Self::Read(error)
            | Self::Write(error) => Some(error),
            Self::Encode(error) | Self::Decode(error) => Some(error),
            Self::Peer(error) => Some(error),
            Self::FrameTooLarge
            | Self::FrameLengthInvalid
            | Self::RequestInvalid(_)
            | Self::ResponseInvalid(_)
            | Self::Timeout
            | Self::Responder(_) => None,
        }
    }
}

/// Public metadata sent to the signer process before it returns one CRL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrlSignerIpcRequest {
    trust_domain_id: String,
    issuer_provider_id: Option<String>,
    snapshot_sha256: String,
    revoked_entry_count: usize,
    serial_numbers: Vec<String>,
}

impl CrlSignerIpcRequest {
    pub fn new(
        trust_domain_id: impl Into<String>,
        snapshot_sha256: impl Into<String>,
        revoked_entry_count: usize,
        serial_numbers: Vec<String>,
    ) -> Result<Self, CrlSignerIpcError> {
        let request = Self {
            trust_domain_id: trust_domain_id.into(),
            issuer_provider_id: None,
            snapshot_sha256: snapshot_sha256.into(),
            revoked_entry_count,
            serial_numbers,
        };
        request.validate()?;
        Ok(request)
    }

    /// Request a CRL for one registered issuer. Legacy requests omit this field.
    pub fn new_for_issuer(
        trust_domain_id: String,
        issuer_provider_id: String,
        snapshot_sha256: String,
        serial_numbers: Vec<String>,
    ) -> Result<Self, CrlSignerIpcError> {
        let mut request = Self::new(
            trust_domain_id,
            snapshot_sha256,
            serial_numbers.len(),
            serial_numbers,
        )?;
        request.issuer_provider_id = Some(issuer_provider_id);
        request.validate()?;
        Ok(request)
    }

    pub fn issuer_provider_id(&self) -> Option<&str> {
        self.issuer_provider_id.as_deref()
    }

    pub fn trust_domain_id(&self) -> &str {
        &self.trust_domain_id
    }

    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }

    pub fn revoked_entry_count(&self) -> usize {
        self.revoked_entry_count
    }

    pub fn serial_numbers(&self) -> &[String] {
        &self.serial_numbers
    }

    fn validate(&self) -> Result<(), CrlSignerIpcError> {
        if !valid_text(&self.trust_domain_id)
            || self
                .issuer_provider_id
                .as_deref()
                .is_some_and(|id| !valid_text(id))
            || !is_lower_hex_digest(&self.snapshot_sha256)
            || self.revoked_entry_count > MAX_CRL_SIGNER_ENTRY_COUNT
            || self.serial_numbers.len() > MAX_CRL_SIGNER_IPC_SERIALS
            || self.serial_numbers.len() != self.revoked_entry_count
        {
            return Err(CrlSignerIpcError::RequestInvalid(REQUEST_INVALID));
        }
        let mut seen = BTreeSet::new();
        for serial in &self.serial_numbers {
            if !valid_text(serial) || !seen.insert(serial) {
                return Err(CrlSignerIpcError::RequestInvalid(REQUEST_INVALID));
            }
        }
        Ok(())
    }
}

/// Public response returned by a signer process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrlSignerIpcResponse {
    der: Vec<u8>,
    issuer_der: Vec<u8>,
    root_der: Option<Vec<u8>>,
    signer_result: CrlSignerResult,
}

impl CrlSignerIpcResponse {
    pub fn new(
        der: Vec<u8>,
        issuer_der: Vec<u8>,
        signer_result: CrlSignerResult,
    ) -> Result<Self, CrlSignerIpcError> {
        if der.is_empty() {
            return Err(CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID));
        }
        if der.len() > MAX_CRL_SIGNER_DER_BYTES {
            return Err(CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID));
        }
        if issuer_der.is_empty() || issuer_der.len() > MAX_CRL_SIGNER_ISSUER_DER_BYTES {
            return Err(CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID));
        }
        Ok(Self {
            der,
            issuer_der,
            root_der: None,
            signer_result,
        })
    }

    /// Include the public root for issuer-scoped publication. The receiver
    /// verifies it against its independently registered root fingerprint.
    pub fn new_with_root(
        der: Vec<u8>,
        issuer_der: Vec<u8>,
        root_der: Vec<u8>,
        signer_result: CrlSignerResult,
    ) -> Result<Self, CrlSignerIpcError> {
        if root_der.is_empty() || root_der.len() > MAX_CRL_SIGNER_ISSUER_DER_BYTES {
            return Err(CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID));
        }
        let mut response = Self::new(der, issuer_der, signer_result)?;
        response.root_der = Some(root_der);
        Ok(response)
    }

    pub fn root_der(&self) -> Option<&[u8]> {
        self.root_der.as_deref()
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn issuer_der(&self) -> &[u8] {
        &self.issuer_der
    }

    pub fn signer_result(&self) -> &CrlSignerResult {
        &self.signer_result
    }
}

/// Callback used by the IPC server after the request DTO is validated.
pub trait CrlSignerIpcResponder: Send + Sync {
    fn respond(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError>;
}

#[derive(Serialize)]
struct RequestWire<'a> {
    trust_domain_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_provider_id: Option<&'a str>,
    snapshot_sha256: &'a str,
    revoked_entry_count: usize,
    serial_numbers: &'a [String],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestWireOwned {
    trust_domain_id: String,
    #[serde(default)]
    issuer_provider_id: Option<String>,
    snapshot_sha256: String,
    revoked_entry_count: usize,
    serial_numbers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseWire {
    crl_der_base64: String,
    issuer_der_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_der_base64: Option<String>,
    artifact_sha256: String,
    snapshot_sha256: String,
    issuer_certificate_sha256: String,
    snapshot_entry_count: usize,
    issuer: String,
    this_update: i64,
    next_update: Option<i64>,
}

impl<'a> From<&'a CrlSignerIpcRequest> for RequestWire<'a> {
    fn from(value: &'a CrlSignerIpcRequest) -> Self {
        Self {
            trust_domain_id: &value.trust_domain_id,
            issuer_provider_id: value.issuer_provider_id(),
            snapshot_sha256: &value.snapshot_sha256,
            revoked_entry_count: value.revoked_entry_count,
            serial_numbers: &value.serial_numbers,
        }
    }
}

impl TryFrom<RequestWireOwned> for CrlSignerIpcRequest {
    type Error = CrlSignerIpcError;

    fn try_from(value: RequestWireOwned) -> Result<Self, Self::Error> {
        let mut request = Self::new(
            value.trust_domain_id,
            value.snapshot_sha256,
            value.revoked_entry_count,
            value.serial_numbers,
        )?;
        request.issuer_provider_id = value.issuer_provider_id;
        request.validate()?;
        Ok(request)
    }
}

impl From<&CrlSignerIpcResponse> for ResponseWire {
    fn from(value: &CrlSignerIpcResponse) -> Self {
        let metadata = value.signer_result.metadata();
        Self {
            crl_der_base64: STANDARD.encode(value.der()),
            issuer_der_base64: STANDARD.encode(value.issuer_der()),
            root_der_base64: value.root_der().map(|root| STANDARD.encode(root)),
            artifact_sha256: value.signer_result.artifact_sha256().to_owned(),
            snapshot_sha256: value.signer_result.snapshot_sha256().to_owned(),
            issuer_certificate_sha256: value.signer_result.issuer_certificate_sha256().to_owned(),
            snapshot_entry_count: value.signer_result.snapshot_entry_count(),
            issuer: metadata.issuer.clone(),
            this_update: metadata.this_update,
            next_update: metadata.next_update,
        }
    }
}

impl TryFrom<ResponseWire> for CrlSignerIpcResponse {
    type Error = CrlSignerIpcError;

    fn try_from(value: ResponseWire) -> Result<Self, Self::Error> {
        let der = STANDARD
            .decode(value.crl_der_base64)
            .map_err(|_| CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID))?;
        let issuer_der = STANDARD
            .decode(value.issuer_der_base64)
            .map_err(|_| CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID))?;
        let signer_result = CrlSignerResult::new(
            &value.artifact_sha256,
            &value.snapshot_sha256,
            &value.issuer_certificate_sha256,
            value.snapshot_entry_count,
            CrlArtifactMetadata {
                issuer: value.issuer,
                this_update: value.this_update,
                next_update: value.next_update,
            },
        )
        .map_err(|_| CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID))?;
        match value.root_der_base64 {
            Some(root) => Self::new_with_root(
                der,
                issuer_der,
                STANDARD
                    .decode(root)
                    .map_err(|_| CrlSignerIpcError::ResponseInvalid(RESPONSE_INVALID))?,
                signer_result,
            ),
            None => Self::new(der, issuer_der, signer_result),
        }
    }
}

/// Bind a protected Unix socket with the existing owner-only policy.
#[cfg(unix)]
pub fn bind_private_socket(path: &Path) -> Result<UnixListener, CrlSignerIpcError> {
    crate::private_ca_signer_ipc::bind_private_socket(path).map_err(CrlSignerIpcError::Peer)
}

/// Serve one validated request on a protected Unix listener.
pub async fn serve_one(
    listener: &UnixListener,
    responder: Arc<dyn CrlSignerIpcResponder>,
) -> Result<(), CrlSignerIpcError> {
    let (mut stream, _) = listener.accept().await.map_err(CrlSignerIpcError::Accept)?;
    let request: RequestWireOwned = read_json_frame(&mut stream).await?;
    let request = CrlSignerIpcRequest::try_from(request)?;
    let response = responder.respond(&request)?;
    write_json_frame(&mut stream, &ResponseWire::from(&response)).await
}

/// Accept one connection after verifying its Unix peer euid.
#[cfg(unix)]
pub async fn serve_one_for_user(
    listener: &UnixListener,
    expected_uid: u32,
    responder: Arc<dyn CrlSignerIpcResponder>,
) -> Result<(), CrlSignerIpcError> {
    let (mut stream, _) = listener.accept().await.map_err(CrlSignerIpcError::Accept)?;
    crate::private_ca_signer_ipc::verify_peer_uid(&stream, expected_uid)
        .map_err(CrlSignerIpcError::Peer)?;
    let request: RequestWireOwned = read_json_frame(&mut stream).await?;
    let request = CrlSignerIpcRequest::try_from(request)?;
    let response = responder.respond(&request)?;
    write_json_frame(&mut stream, &ResponseWire::from(&response)).await
}

/// Serve requests until the caller signals shutdown. One bad connection is
/// isolated and does not stop the protected listener.
pub async fn serve_until_shutdown(
    listener: &UnixListener,
    responder: Arc<dyn CrlSignerIpcResponder>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CrlSignerIpcError> {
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
                let (mut stream, _) = accepted.map_err(CrlSignerIpcError::Accept)?;
                let request = read_json_frame::<_, RequestWireOwned>(&mut stream).await;
                let result = request.and_then(CrlSignerIpcRequest::try_from);
                match result {
                    Ok(request) => match responder.respond(&request) {
                        Ok(response) => {
                            if let Err(error) = write_json_frame(&mut stream, &ResponseWire::from(&response)).await {
                                tracing::warn!(error = %error, "CRL signer IPC response failed");
                            }
                        }
                        Err(error) => tracing::warn!(error = %error, "CRL signer IPC responder failed"),
                    },
                    Err(error) => tracing::warn!(error = %error, "CRL signer IPC request failed"),
                }
            }
        }
    }
}

/// Connect and exchange one bounded CRL signer request/result pair.
pub async fn sign_once<P: AsRef<Path>>(
    socket_path: P,
    request: &CrlSignerIpcRequest,
) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(CrlSignerIpcError::Connect)?;
    sign_once_stream(&mut stream, request).await
}

async fn sign_once_stream(
    stream: &mut UnixStream,
    request: &CrlSignerIpcRequest,
) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
    write_json_frame(stream, &RequestWire::from(request)).await?;
    let response: ResponseWire = read_json_frame(stream).await?;
    CrlSignerIpcResponse::try_from(response)
}

/// Connect and exchange one pair with an asynchronous timeout.
pub async fn sign_once_with_timeout<P: AsRef<Path>>(
    socket_path: P,
    request: &CrlSignerIpcRequest,
    timeout_duration: Duration,
) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
    match timeout(timeout_duration, sign_once(socket_path, request)).await {
        Ok(result) => result,
        Err(_) => Err(CrlSignerIpcError::Timeout),
    }
}

/// Connect and exchange one CRL request/result pair after verifying the Unix
/// peer's effective user ID.
///
/// The identity check runs immediately after connect and before any request
/// frame is written. A peer mismatch is returned as a permanent identity
/// failure; the caller must not retry the request against the same endpoint
/// without changing the identity policy. The timeout covers connect, peer
/// identity lookup, frame I/O and response validation.
#[cfg(unix)]
pub async fn sign_once_with_timeout_for_user<P: AsRef<Path>>(
    socket_path: P,
    request: &CrlSignerIpcRequest,
    expected_uid: u32,
    timeout_duration: Duration,
) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
    match timeout(timeout_duration, async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(CrlSignerIpcError::Connect)?;
        crate::private_ca_signer_ipc::verify_peer_uid(&stream, expected_uid)
            .map_err(CrlSignerIpcError::Peer)?;
        sign_once_stream(&mut stream, request).await
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(CrlSignerIpcError::Timeout),
    }
}

fn valid_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CRL_SIGNER_IPC_TEXT_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

async fn read_json_frame<R, T>(stream: &mut R) -> Result<T, CrlSignerIpcError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let payload = read_frame(stream).await?;
    serde_json::from_slice(&payload).map_err(CrlSignerIpcError::Decode)
}

async fn write_json_frame<W, T>(stream: &mut W, value: &T) -> Result<(), CrlSignerIpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value).map_err(CrlSignerIpcError::Encode)?;
    write_frame(stream, &payload).await
}

async fn read_frame<R>(stream: &mut R) -> Result<Vec<u8>, CrlSignerIpcError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(CrlSignerIpcError::Read)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(CrlSignerIpcError::FrameLengthInvalid);
    }
    if length > MAX_CRL_SIGNER_IPC_FRAME_BYTES {
        return Err(CrlSignerIpcError::FrameTooLarge);
    }
    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(CrlSignerIpcError::Read)?;
    Ok(payload)
}

async fn write_frame<W>(stream: &mut W, payload: &[u8]) -> Result<(), CrlSignerIpcError>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        return Err(CrlSignerIpcError::FrameLengthInvalid);
    }
    if payload.len() > MAX_CRL_SIGNER_IPC_FRAME_BYTES {
        return Err(CrlSignerIpcError::FrameTooLarge);
    }
    let length = u32::try_from(payload.len()).expect("frame limit fits in u32");
    stream
        .write_all(&length.to_be_bytes())
        .await
        .map_err(CrlSignerIpcError::Write)?;
    stream
        .write_all(payload)
        .await
        .map_err(CrlSignerIpcError::Write)
}
