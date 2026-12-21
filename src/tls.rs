//! Explicit inbound TLS configuration and listener integration.
//!
//! The TLS listener wraps the existing Tokio TCP listener. TLS is enabled
//! only after certificate material has been validated and a TLS 1.3 Rustls
//! server configuration has been built. A failed handshake closes that
//! connection and the listener continues accepting later connections.

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::ServerConfig,
};
use std::{
    env, fmt, fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const TLS_ENABLED_ENV: &str = "TLS_ENABLED";
const TLS_CERT_PATH_ENV: &str = "TLS_CERT_PATH";
const TLS_KEY_PATH_ENV: &str = "TLS_KEY_PATH";
const TLS_PROTOCOL_ENV: &str = "TLS_PROTOCOL";
const DEFAULT_TLS_PROTOCOL: &str = "tls1.3";

/// The protocol versions accepted by the inbound TLS configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProtocol {
    /// TLS 1.3 is the only enabled protocol for the first listener boundary.
    Tls13,
}

impl TlsProtocol {
    fn parse(value: &str) -> Result<Self, TlsConfigError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tls1.3" | "tlsv1.3" => Ok(Self::Tls13),
            value => Err(TlsConfigError::InvalidProtocol {
                value: value.to_string(),
            }),
        }
    }
}

/// Input values used to build [`TlsConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    /// Whether an inbound TLS configuration is requested.
    pub enabled: bool,
    /// PEM file containing the server certificate chain.
    pub certificate_path: Option<PathBuf>,
    /// PEM file containing the server private key.
    pub private_key_path: Option<PathBuf>,
    /// Explicit protocol selection.  Only TLS 1.3 is accepted.
    pub protocol: String,
}

impl TlsSettings {
    /// Return the disabled default.  Certificate paths are intentionally not
    /// read when TLS is disabled so the existing plain HTTP startup path stays
    /// unchanged.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            certificate_path: None,
            private_key_path: None,
            protocol: DEFAULT_TLS_PROTOCOL.to_string(),
        }
    }

    /// Build enabled settings for an explicit certificate and key path.
    pub fn enabled(
        certificate_path: impl Into<PathBuf>,
        private_key_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            enabled: true,
            certificate_path: Some(certificate_path.into()),
            private_key_path: Some(private_key_path.into()),
            protocol: DEFAULT_TLS_PROTOCOL.to_string(),
        }
    }

    /// Read the TLS settings from process environment variables.
    pub fn from_env() -> Result<Self, TlsConfigError> {
        let enabled = match env::var_os(TLS_ENABLED_ENV) {
            None => false,
            Some(value) => parse_bool(TLS_ENABLED_ENV, &value)?,
        };

        if !enabled {
            return Ok(Self::disabled());
        }

        let certificate_path = required_path(TLS_CERT_PATH_ENV)?;
        let private_key_path = required_path(TLS_KEY_PATH_ENV)?;
        let protocol = match env::var_os(TLS_PROTOCOL_ENV) {
            None => DEFAULT_TLS_PROTOCOL.to_string(),
            Some(value) => value.to_str().map(str::to_owned).ok_or_else(|| {
                TlsConfigError::InvalidProtocol {
                    value: "<non-UTF-8>".to_string(),
                }
            })?,
        };
        TlsProtocol::parse(&protocol)?;

        Ok(Self {
            enabled,
            certificate_path: Some(certificate_path),
            private_key_path: Some(private_key_path),
            protocol,
        })
    }
}

/// A validated TLS configuration ready for a Rustls acceptor.
#[derive(Clone)]
pub struct TlsConfig {
    settings: TlsSettings,
    server_config: Option<Arc<ServerConfig>>,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsConfig")
            .field("settings", &self.settings)
            .field("server_config_built", &self.server_config.is_some())
            .finish()
    }
}

impl TlsConfig {
    /// Parse and validate the environment configuration.
    pub fn from_env() -> Result<Self, TlsConfigError> {
        Self::from_settings(TlsSettings::from_env()?)
    }

    /// Validate explicit settings and, when enabled, build a Rustls server
    /// configuration.  The returned configuration has no client certificate
    /// requirement.  mTLS, CA management and certificate issuance remain
    /// outside this boundary.
    pub fn from_settings(settings: TlsSettings) -> Result<Self, TlsConfigError> {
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
                .ok_or(TlsConfigError::MissingSetting {
                    name: TLS_CERT_PATH_ENV,
                })?;
        let private_key_path =
            settings
                .private_key_path
                .as_deref()
                .ok_or(TlsConfigError::MissingSetting {
                    name: TLS_KEY_PATH_ENV,
                })?;
        let protocol = TlsProtocol::parse(&settings.protocol)?;
        let server_config = build_server_config(certificate_path, private_key_path, protocol)?;

        Ok(Self {
            settings,
            server_config: Some(Arc::new(server_config)),
        })
    }

    /// Whether a validated TLS server configuration is enabled.
    pub fn is_enabled(&self) -> bool {
        self.server_config.is_some()
    }

    /// Return the Rustls configuration for use by a future TLS acceptor.
    pub fn server_config(&self) -> Option<Arc<ServerConfig>> {
        self.server_config.clone()
    }

    /// Return the validated input settings without exposing certificate data.
    pub fn settings(&self) -> &TlsSettings {
        &self.settings
    }
}

/// A Tokio TCP listener that accepts only TLS connections.
///
/// The listener performs the Rustls handshake before handing a stream to
/// Axum. Plain HTTP bytes, protocol mismatches and other handshake failures
/// are rejected by closing that connection; they never reach the HTTP router.
pub struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

/// Connection metadata produced by [`TlsListener`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsRemoteAddr(SocketAddr);

impl TlsRemoteAddr {
    /// Return the peer address used by the existing HTTP connection metadata.
    pub fn socket_addr(self) -> SocketAddr {
        self.0
    }
}

impl TlsListener {
    /// Wrap a bound TCP listener with the validated Rustls server config.
    pub fn new(listener: TcpListener, server_config: Arc<ServerConfig>) -> Self {
        Self {
            listener,
            acceptor: TlsAcceptor::from(server_config),
        }
    }

    /// Bind a TLS listener to an address.
    pub async fn bind(addr: SocketAddr, server_config: Arc<ServerConfig>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self::new(listener, server_config))
    }

    /// Return the address of the underlying TCP listener.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = TlsRemoteAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, remote_addr) = match self.listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::error!(%error, "TLS listener failed to accept a TCP connection");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };

            match self.acceptor.accept(stream).await {
                Ok(stream) => return (stream, TlsRemoteAddr(remote_addr)),
                Err(error) => {
                    tracing::warn!(
                        peer = %remote_addr,
                        %error,
                        "TLS handshake rejected"
                    );
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr().map(TlsRemoteAddr)
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for TlsRemoteAddr {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        *stream.remote_addr()
    }
}

/// Errors returned before any TLS listener can be constructed.
#[derive(Debug, PartialEq, Eq)]
pub enum TlsConfigError {
    /// A required environment setting or path was not supplied.
    MissingSetting { name: &'static str },
    /// A boolean setting could not be parsed without guessing its intent.
    InvalidBoolean { name: &'static str, value: String },
    /// The selected protocol is outside the supported allow-list.
    InvalidProtocol { value: String },
    /// The certificate or key file could not be read.
    ReadFile {
        name: &'static str,
        path: PathBuf,
        message: String,
    },
    /// The certificate or key file contains no bytes.
    EmptyFile { name: &'static str, path: PathBuf },
    /// The certificate PEM could not be decoded.
    InvalidCertificate { path: PathBuf, message: String },
    /// The private-key PEM could not be decoded.
    InvalidPrivateKey { path: PathBuf, message: String },
    /// The certificate file did not contain a certificate section.
    NoCertificate { path: PathBuf },
    /// Rustls rejected the certificate and private-key combination.
    InvalidCertificateKeyPair { message: String },
    /// Rustls could not construct a server configuration from the selected
    /// protocol and cryptographic provider.
    BuildServerConfig { message: String },
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSetting { name } => {
                write!(formatter, "{name} must be set when TLS is enabled")
            }
            Self::InvalidBoolean { name, value } => {
                write!(formatter, "{name} has invalid boolean value '{value}'")
            }
            Self::InvalidProtocol { value } => write!(
                formatter,
                "{TLS_PROTOCOL_ENV} has unsupported protocol '{value}'; only TLS 1.3 is allowed"
            ),
            Self::ReadFile {
                name,
                path,
                message,
            } => write!(
                formatter,
                "failed to read {name} file '{}': {message}",
                path.display()
            ),
            Self::EmptyFile { name, path } => {
                write!(
                    formatter,
                    "{name} file '{}' must not be empty",
                    path.display()
                )
            }
            Self::InvalidCertificate { path, message } => write!(
                formatter,
                "invalid TLS certificate file '{}': {message}",
                path.display()
            ),
            Self::InvalidPrivateKey { path, message } => write!(
                formatter,
                "invalid TLS private-key file '{}': {message}",
                path.display()
            ),
            Self::NoCertificate { path } => write!(
                formatter,
                "TLS certificate file '{}' contains no certificate",
                path.display()
            ),
            Self::InvalidCertificateKeyPair { message } => {
                write!(
                    formatter,
                    "TLS certificate and private key are not a valid pair: {message}"
                )
            }
            Self::BuildServerConfig { message } => {
                write!(
                    formatter,
                    "failed to build TLS server configuration: {message}"
                )
            }
        }
    }
}

impl std::error::Error for TlsConfigError {}

fn parse_bool(name: &'static str, value: &std::ffi::OsStr) -> Result<bool, TlsConfigError> {
    let value = value
        .to_str()
        .ok_or_else(|| TlsConfigError::InvalidBoolean {
            name,
            value: "<non-UTF-8>".to_string(),
        })?
        .trim()
        .to_ascii_lowercase();
    match value.as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(TlsConfigError::InvalidBoolean { name, value }),
    }
}

fn required_path(name: &'static str) -> Result<PathBuf, TlsConfigError> {
    let value = env::var(name).map_err(|_| TlsConfigError::MissingSetting { name })?;
    if value.trim().is_empty() {
        return Err(TlsConfigError::MissingSetting { name });
    }
    Ok(PathBuf::from(value.trim()))
}

fn build_server_config(
    certificate_path: &Path,
    private_key_path: &Path,
    protocol: TlsProtocol,
) -> Result<ServerConfig, TlsConfigError> {
    let certificate_bytes = read_material(TLS_CERT_PATH_ENV, certificate_path)?;
    let certificates = CertificateDer::pem_slice_iter(&certificate_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TlsConfigError::InvalidCertificate {
            path: certificate_path.to_path_buf(),
            message: error.to_string(),
        })?;
    if certificates.is_empty() {
        return Err(TlsConfigError::NoCertificate {
            path: certificate_path.to_path_buf(),
        });
    }

    let private_key_bytes = read_material(TLS_KEY_PATH_ENV, private_key_path)?;
    let private_key = PrivateKeyDer::from_pem_slice(&private_key_bytes).map_err(|error| {
        TlsConfigError::InvalidPrivateKey {
            path: private_key_path.to_path_buf(),
            message: error.to_string(),
        }
    })?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let protocol_versions = match protocol {
        TlsProtocol::Tls13 => [&rustls::version::TLS13],
    };
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&protocol_versions)
        .map_err(|error| TlsConfigError::BuildServerConfig {
            message: error.to_string(),
        })?;
    builder
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .map_err(|error| TlsConfigError::InvalidCertificateKeyPair {
            message: error.to_string(),
        })
}

fn read_material(name: &'static str, path: &Path) -> Result<Vec<u8>, TlsConfigError> {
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
    Ok(bytes)
}
