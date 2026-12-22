//! Build a machine mTLS server configuration from an explicit trust snapshot.
//!
//! This helper reads only the server certificate and private key paths. Client
//! trust roots come from a previously validated [`TrustBundleSnapshot`]. It
//! does not read or watch a client CA file, query a database, or start a
//! background task. Callers can pass the returned configuration to
//! `MachineMtlsListener::replace_server_config` for future handshakes.

use crate::mtls_trust_bundle_runtime::TrustBundleSnapshot;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    ServerConfig,
};
use std::{
    fmt, fs,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Build errors for an explicit server configuration and trust snapshot.
#[derive(Debug)]
pub enum TrustBundleServerConfigError {
    ReadCertificate { path: PathBuf, message: String },
    InvalidCertificate { path: PathBuf, message: String },
    EmptyCertificateChain { path: PathBuf },
    ReadPrivateKey { path: PathBuf, message: String },
    InvalidPrivateKey { path: PathBuf, message: String },
    BuildClientVerifier { message: String },
    BuildServerConfig { message: String },
}

impl fmt::Display for TrustBundleServerConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadCertificate { path, message } => {
                write!(
                    formatter,
                    "unable to read server certificate '{}': {message}",
                    path.display()
                )
            }
            Self::InvalidCertificate { path, message } => {
                write!(
                    formatter,
                    "invalid server certificate PEM '{}': {message}",
                    path.display()
                )
            }
            Self::EmptyCertificateChain { path } => {
                write!(
                    formatter,
                    "server certificate PEM '{}' is empty",
                    path.display()
                )
            }
            Self::ReadPrivateKey { path, message } => {
                write!(
                    formatter,
                    "unable to read server private key '{}': {message}",
                    path.display()
                )
            }
            Self::InvalidPrivateKey { path, message } => {
                write!(
                    formatter,
                    "invalid server private key PEM '{}': {message}",
                    path.display()
                )
            }
            Self::BuildClientVerifier { message } => {
                write!(
                    formatter,
                    "failed to build client certificate verifier: {message}"
                )
            }
            Self::BuildServerConfig { message } => {
                write!(
                    formatter,
                    "failed to build machine mTLS server configuration: {message}"
                )
            }
        }
    }
}

impl std::error::Error for TrustBundleServerConfigError {}

/// Build a TLS 1.3 server configuration from server PEM paths and a validated
/// client trust snapshot.
///
/// The snapshot owns the `RootCertStore` used by the client certificate
/// verifier. A caller must publish the snapshot through
/// [`MachineTrustBundleRuntime`](crate::mtls_trust_bundle_runtime::MachineTrustBundleRuntime)
/// before calling this function.
pub fn build_machine_server_config_from_snapshot(
    server_certificate_path: &Path,
    server_private_key_path: &Path,
    snapshot: &TrustBundleSnapshot,
) -> Result<Arc<ServerConfig>, TrustBundleServerConfigError> {
    let server_certificates = load_certificates(server_certificate_path)?;
    let private_key = load_private_key(server_private_key_path)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(snapshot.roots.clone(), provider.clone())
            .build()
            .map_err(|error| TrustBundleServerConfigError::BuildClientVerifier {
                message: error.to_string(),
            })?;
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| TrustBundleServerConfigError::BuildServerConfig {
            message: error.to_string(),
        })?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certificates, private_key)
        .map_err(|error| TrustBundleServerConfigError::BuildServerConfig {
            message: error.to_string(),
        })?;
    Ok(Arc::new(server_config))
}

fn load_certificates(
    path: &Path,
) -> Result<Vec<CertificateDer<'static>>, TrustBundleServerConfigError> {
    let bytes = fs::read(path).map_err(|error| TrustBundleServerConfigError::ReadCertificate {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TrustBundleServerConfigError::InvalidCertificate {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect::<Vec<_>>();
    if certificates.is_empty() {
        return Err(TrustBundleServerConfigError::EmptyCertificateChain {
            path: path.to_path_buf(),
        });
    }
    Ok(certificates)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TrustBundleServerConfigError> {
    let bytes = fs::read(path).map_err(|error| TrustBundleServerConfigError::ReadPrivateKey {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|error| {
        TrustBundleServerConfigError::InvalidPrivateKey {
            path: path.to_path_buf(),
            message: error.to_string(),
        }
    })
}
