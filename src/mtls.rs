//! Independent mutual-TLS listener boundary.
//!
//! This module validates a dedicated server certificate and a client trust
//! bundle, then requires a client certificate during the TLS 1.3 handshake.
//! It is intentionally not mounted by the application startup path yet. A
//! future machine listener can use this boundary before adding certificate
//! identity mapping or business authorization.

use crate::mtls_trust_bundle::load_pem_bundle_file;
use crate::tls::TlsConfigError;
use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    ServerConfig, ServerConnection,
};
use sha2::{Digest, Sha256};
use std::{
    env, fmt, fs, io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const MTLS_ENABLED_ENV: &str = "MTLS_ENABLED";
const MTLS_CERT_PATH_ENV: &str = "MTLS_CERT_PATH";
const MTLS_KEY_PATH_ENV: &str = "MTLS_KEY_PATH";
const MTLS_CLIENT_CA_PATH_ENV: &str = "MTLS_CLIENT_CA_PATH";
const MTLS_ADDR_ENV: &str = "MTLS_ADDR";
const MTLS_PORT_ENV: &str = "MTLS_PORT";
const MTLS_PROTOCOL_ENV: &str = "MTLS_PROTOCOL";
const DEFAULT_MTLS_PROTOCOL: &str = "tls1.3";

/// Input values used to build the independent mTLS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsSettings {
    /// Whether the independent mTLS listener is requested.
    pub enabled: bool,
    /// PEM file containing the server certificate chain.
    pub certificate_path: Option<PathBuf>,
    /// PEM file containing the server private key.
    pub private_key_path: Option<PathBuf>,
    /// PEM file containing one or more trusted client CA certificates.
    pub client_ca_path: Option<PathBuf>,
    /// Loopback or explicitly configured address for the future listener.
    pub listen_addr: SocketAddr,
    /// Explicit protocol selection. Only TLS 1.3 is accepted.
    pub protocol: String,
}

impl MtlsSettings {
    /// Return a disabled setting that never reads certificate material.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            certificate_path: None,
            private_key_path: None,
            client_ca_path: None,
            listen_addr: SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
            protocol: DEFAULT_MTLS_PROTOCOL.to_string(),
        }
    }

    /// Build enabled settings for explicit certificate and listener material.
    pub fn enabled(
        certificate_path: impl Into<PathBuf>,
        private_key_path: impl Into<PathBuf>,
        client_ca_path: impl Into<PathBuf>,
        listen_addr: SocketAddr,
    ) -> Self {
        Self {
            enabled: true,
            certificate_path: Some(certificate_path.into()),
            private_key_path: Some(private_key_path.into()),
            client_ca_path: Some(client_ca_path.into()),
            listen_addr,
            protocol: DEFAULT_MTLS_PROTOCOL.to_string(),
        }
    }

    /// Read explicit mTLS settings from the process environment.
    pub fn from_env() -> Result<Self, MtlsConfigError> {
        Self::from_env_with_client_ca(None)
    }

    /// Use an explicitly configured trust source when the caller owns reloads.
    pub fn from_env_with_client_ca(client_ca: Option<&Path>) -> Result<Self, MtlsConfigError> {
        let enabled = match env::var_os(MTLS_ENABLED_ENV) {
            None => false,
            Some(value) => parse_bool(MTLS_ENABLED_ENV, &value)?,
        };
        if !enabled {
            return Ok(Self::disabled());
        }

        let certificate_path = required_path(MTLS_CERT_PATH_ENV)?;
        let private_key_path = required_path(MTLS_KEY_PATH_ENV)?;
        let client_ca_path = match client_ca {
            Some(path) => path.to_path_buf(),
            None => required_path(MTLS_CLIENT_CA_PATH_ENV)?,
        };
        let address = required_string(MTLS_ADDR_ENV)?;
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| MtlsConfigError::InvalidAddress { value: address })?;
        let port = required_string(MTLS_PORT_ENV)?;
        let port = port
            .parse::<u16>()
            .map_err(|_| MtlsConfigError::InvalidPort { value: port })?;
        let protocol = match env::var_os(MTLS_PROTOCOL_ENV) {
            None => DEFAULT_MTLS_PROTOCOL.to_string(),
            Some(value) => value.to_str().map(str::to_owned).ok_or_else(|| {
                MtlsConfigError::InvalidProtocol {
                    value: "<non-UTF-8>".to_string(),
                }
            })?,
        };
        validate_protocol(&protocol)?;

        Ok(Self {
            enabled,
            certificate_path: Some(certificate_path),
            private_key_path: Some(private_key_path),
            client_ca_path: Some(client_ca_path),
            listen_addr: SocketAddr::new(address, port),
            protocol,
        })
    }
}

/// A validated mTLS configuration ready for a future dedicated listener.
#[derive(Clone)]
pub struct MtlsConfig {
    settings: MtlsSettings,
    server_config: Option<Arc<ServerConfig>>,
}

impl fmt::Debug for MtlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MtlsConfig")
            .field("settings", &self.settings)
            .field("server_config_built", &self.server_config.is_some())
            .finish()
    }
}

impl MtlsConfig {
    /// Parse and validate the explicit environment configuration.
    pub fn from_env() -> Result<Self, MtlsConfigError> {
        Self::from_settings(MtlsSettings::from_env()?)
    }

    /// Validate certificate/key/trust material and build a client-authenticated
    /// TLS 1.3 server configuration. The returned configuration is not mounted
    /// by the application startup path.
    pub fn from_settings(settings: MtlsSettings) -> Result<Self, MtlsConfigError> {
        if !settings.enabled {
            return Ok(Self {
                settings,
                server_config: None,
            });
        }

        let certificate_path =
            settings
                .certificate_path
                .as_deref()
                .ok_or(MtlsConfigError::MissingSetting {
                    name: MTLS_CERT_PATH_ENV,
                })?;
        let private_key_path =
            settings
                .private_key_path
                .as_deref()
                .ok_or(MtlsConfigError::MissingSetting {
                    name: MTLS_KEY_PATH_ENV,
                })?;
        let client_ca_path =
            settings
                .client_ca_path
                .as_deref()
                .ok_or(MtlsConfigError::MissingSetting {
                    name: MTLS_CLIENT_CA_PATH_ENV,
                })?;
        validate_protocol(&settings.protocol)?;

        let server_certificates = load_certificates(MTLS_CERT_PATH_ENV, certificate_path)?;
        let private_key = load_private_key(MTLS_KEY_PATH_ENV, private_key_path)?;
        let (roots, _) = load_pem_bundle_file(client_ca_path, None, None).map_err(|error| {
            MtlsConfigError::ClientTrust {
                path: client_ca_path.to_path_buf(),
                message: error.to_string(),
            }
        })?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|error| MtlsConfigError::ClientTrust {
                    path: client_ca_path.to_path_buf(),
                    message: error.to_string(),
                })?;
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| MtlsConfigError::BuildServerConfig {
                message: error.to_string(),
            })?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certificates, private_key)
            .map_err(|error| MtlsConfigError::InvalidCertificateKeyPair {
                message: error.to_string(),
            })?;

        Ok(Self {
            settings,
            server_config: Some(Arc::new(server_config)),
        })
    }

    /// Whether the independent mTLS server configuration is enabled.
    pub fn is_enabled(&self) -> bool {
        self.server_config.is_some()
    }

    /// Return the validated server configuration for a dedicated listener.
    pub fn server_config(&self) -> Option<Arc<ServerConfig>> {
        self.server_config.clone()
    }

    /// Return the validated listener settings.
    pub fn settings(&self) -> &MtlsSettings {
        &self.settings
    }
}

/// A listener that requires a client certificate signed by the configured CA.
/// It is intentionally independent from the public `TlsListener` and is not
/// mounted by the application startup path.
pub struct MtlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

/// Connection metadata produced by [`MtlsListener`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtlsRemoteAddr(SocketAddr);

impl MtlsRemoteAddr {
    /// Return the peer address for future machine listener integration.
    pub fn socket_addr(self) -> SocketAddr {
        self.0
    }
}

/// Evidence extracted after a client-authenticated TLS handshake.
///
/// The context contains only transport evidence. It does not parse identity
/// names, select a tenant, or grant business permissions. Callers must invoke
/// this helper only after [`MtlsListener::accept`] returns successfully.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeerContext {
    remote_addr: SocketAddr,
    leaf_certificate_sha256: String,
    certificate_chain_len: usize,
    client_certificate_verified: bool,
    forwarded_by: Option<String>,
}

impl VerifiedPeerContext {
    /// Extract verified transport evidence from a completed server handshake.
    pub fn from_server_connection(
        connection: &ServerConnection,
        remote_addr: SocketAddr,
    ) -> Result<Self, VerifiedPeerContextError> {
        if connection.is_handshaking() {
            return Err(VerifiedPeerContextError::HandshakeIncomplete);
        }
        let certificates = connection
            .peer_certificates()
            .ok_or(VerifiedPeerContextError::NoPeerCertificate)?;
        let leaf = certificates
            .first()
            .ok_or(VerifiedPeerContextError::EmptyCertificateChain)?;

        Ok(Self {
            remote_addr,
            leaf_certificate_sha256: hex::encode(Sha256::digest(leaf.as_ref())),
            certificate_chain_len: certificates.len(),
            client_certificate_verified: true,
            forwarded_by: None,
        })
    }

    /// Record a chain verified by the origin after an authenticated proxy
    /// attested possession of the forwarded client key.
    pub(crate) fn from_verified_forwarded(
        leaf: &[u8],
        chain_len: usize,
        proxy_sha256: &str,
        remote_addr: SocketAddr,
        _verified: rustls::server::danger::ClientCertVerified,
    ) -> Self {
        Self {
            remote_addr,
            leaf_certificate_sha256: hex::encode(Sha256::digest(leaf)),
            certificate_chain_len: chain_len,
            client_certificate_verified: true,
            forwarded_by: Some(proxy_sha256.to_owned()),
        }
    }

    /// Return the authenticated proxy fingerprint for forwarded evidence.
    pub fn forwarded_by(&self) -> Option<&str> {
        self.forwarded_by.as_deref()
    }

    /// Extract verified transport evidence from a completed mTLS stream.
    pub fn from_stream(
        stream: &TlsStream<TcpStream>,
        remote_addr: SocketAddr,
    ) -> Result<Self, VerifiedPeerContextError> {
        let (_, connection) = stream.get_ref();
        Self::from_server_connection(connection, remote_addr)
    }

    /// Return the remote socket address observed by the listener.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Return the lowercase hexadecimal SHA-256 digest of the leaf DER.
    pub fn leaf_certificate_sha256(&self) -> &str {
        &self.leaf_certificate_sha256
    }

    /// Return the number of certificates in the verified peer chain.
    pub fn certificate_chain_len(&self) -> usize {
        self.certificate_chain_len
    }

    /// Return whether the configured WebPkiClientVerifier accepted the client.
    pub fn client_certificate_verified(&self) -> bool {
        self.client_certificate_verified
    }
}

/// Errors returned when transport evidence is not available for a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedPeerContextError {
    /// The handshake did not provide a client certificate.
    NoPeerCertificate,
    /// The connection has not completed its TLS handshake.
    HandshakeIncomplete,
    /// Rustls reported a peer certificate collection without a leaf.
    EmptyCertificateChain,
}

impl fmt::Display for VerifiedPeerContextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPeerCertificate => formatter.write_str("peer certificate is unavailable"),
            Self::HandshakeIncomplete => formatter.write_str("TLS handshake is incomplete"),
            Self::EmptyCertificateChain => formatter.write_str("peer certificate chain is empty"),
        }
    }
}

impl std::error::Error for VerifiedPeerContextError {}

impl MtlsListener {
    /// Wrap a bound TCP listener with a validated mTLS server configuration.
    pub fn new(listener: TcpListener, server_config: Arc<ServerConfig>) -> Self {
        Self {
            listener,
            acceptor: TlsAcceptor::from(server_config),
        }
    }

    /// Bind an independent mTLS listener to an explicit address.
    pub async fn bind(addr: SocketAddr, server_config: Arc<ServerConfig>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self::new(listener, server_config))
    }

    /// Return the address of the underlying TCP listener.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

impl Listener for MtlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = MtlsRemoteAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, remote_addr) = match self.listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::error!(%error, "mTLS listener failed to accept a TCP connection");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };

            match self.acceptor.accept(stream).await {
                Ok(stream) => return (stream, MtlsRemoteAddr(remote_addr)),
                Err(error) => {
                    tracing::warn!(
                        peer = %remote_addr,
                        %error,
                        "mTLS handshake rejected"
                    );
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr().map(MtlsRemoteAddr)
    }
}

impl Connected<IncomingStream<'_, MtlsListener>> for MtlsRemoteAddr {
    fn connect_info(stream: IncomingStream<'_, MtlsListener>) -> Self {
        *stream.remote_addr()
    }
}

/// Errors returned before an independent mTLS listener can be constructed.
#[derive(Debug, PartialEq, Eq)]
pub enum MtlsConfigError {
    /// A required environment setting or path was not supplied.
    MissingSetting { name: &'static str },
    /// A boolean setting could not be parsed without guessing its intent.
    InvalidBoolean { name: &'static str, value: String },
    /// The selected protocol is outside the supported allow-list.
    InvalidProtocol { value: String },
    /// The listener address is not a valid IP address.
    InvalidAddress { value: String },
    /// The listener port is not a valid numeric port.
    InvalidPort { value: String },
    /// The server certificate/key material failed the shared TLS parser.
    Tls(TlsConfigError),
    /// The client trust bundle could not be loaded into a root store.
    ClientTrust { path: PathBuf, message: String },
    /// Rustls rejected the server certificate and private-key combination.
    InvalidCertificateKeyPair { message: String },
    /// Rustls could not construct the server configuration.
    BuildServerConfig { message: String },
}

impl fmt::Display for MtlsConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSetting { name } => {
                write!(formatter, "{name} must be set when mTLS is enabled")
            }
            Self::InvalidBoolean { name, value } => {
                write!(formatter, "{name} has invalid boolean value '{value}'")
            }
            Self::InvalidProtocol { value } => write!(
                formatter,
                "{MTLS_PROTOCOL_ENV} has unsupported protocol '{value}'; only TLS 1.3 is allowed"
            ),
            Self::InvalidAddress { value } => {
                write!(
                    formatter,
                    "{MTLS_ADDR_ENV} has invalid IP address '{value}'"
                )
            }
            Self::InvalidPort { value } => {
                write!(formatter, "{MTLS_PORT_ENV} has invalid port '{value}'")
            }
            Self::Tls(error) => write!(formatter, "{error}"),
            Self::ClientTrust { path, message } => write!(
                formatter,
                "invalid mTLS client trust bundle '{}': {message}",
                path.display()
            ),
            Self::InvalidCertificateKeyPair { message } => {
                write!(
                    formatter,
                    "mTLS server certificate and private key are invalid: {message}"
                )
            }
            Self::BuildServerConfig { message } => {
                write!(
                    formatter,
                    "failed to build mTLS server configuration: {message}"
                )
            }
        }
    }
}

impl std::error::Error for MtlsConfigError {}

impl From<TlsConfigError> for MtlsConfigError {
    fn from(error: TlsConfigError) -> Self {
        Self::Tls(error)
    }
}

fn parse_bool(name: &'static str, value: &std::ffi::OsStr) -> Result<bool, MtlsConfigError> {
    let value = value
        .to_str()
        .ok_or_else(|| MtlsConfigError::InvalidBoolean {
            name,
            value: "<non-UTF-8>".to_string(),
        })?
        .trim()
        .to_ascii_lowercase();
    match value.as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(MtlsConfigError::InvalidBoolean { name, value }),
    }
}

fn required_string(name: &'static str) -> Result<String, MtlsConfigError> {
    let value = env::var(name).map_err(|_| MtlsConfigError::MissingSetting { name })?;
    let value = value.trim().to_string();
    if value.is_empty() {
        return Err(MtlsConfigError::MissingSetting { name });
    }
    Ok(value)
}

fn required_path(name: &'static str) -> Result<PathBuf, MtlsConfigError> {
    Ok(PathBuf::from(required_string(name)?))
}

fn validate_protocol(value: &str) -> Result<(), MtlsConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "tls1.3" | "tlsv1.3" => Ok(()),
        value => Err(MtlsConfigError::InvalidProtocol {
            value: value.to_string(),
        }),
    }
}

fn load_certificates(
    name: &'static str,
    path: &Path,
) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    let bytes = fs::read(path).map_err(|error| TlsConfigError::ReadFile {
        name,
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    if bytes.is_empty() {
        return Err(TlsConfigError::EmptyFile {
            name,
            path: path.to_path_buf(),
        });
    }
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TlsConfigError::InvalidCertificate {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect::<Vec<_>>();
    if certificates.is_empty() {
        return Err(TlsConfigError::NoCertificate {
            path: path.to_path_buf(),
        });
    }
    Ok(certificates)
}

fn load_private_key(
    name: &'static str,
    path: &Path,
) -> Result<PrivateKeyDer<'static>, TlsConfigError> {
    let bytes = fs::read(path).map_err(|error| TlsConfigError::ReadFile {
        name,
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    if bytes.is_empty() {
        return Err(TlsConfigError::EmptyFile {
            name,
            path: path.to_path_buf(),
        });
    }
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|error| TlsConfigError::InvalidPrivateKey {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}
