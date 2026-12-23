//! Explicit file-backed trust bundle reload and polling.
//!
//! The file format is a public PEM bundle plus a small JSON manifest.  The
//! manifest supplies the version, scope, trust domain, exact PEM digest, and
//! certificate count.  Reload validates all values through
//! [`MachineTrustBundleRuntime::publish`].  Failed reloads never replace the
//! current snapshot.  This module does not query the database, distribute
//! state between processes, or apply a snapshot to a listener.

use serde::Deserialize;
use std::{
    error::Error,
    fmt, fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{sync::watch, time::interval};

use crate::mtls_trust_bundle_runtime::{
    MachineTrustBundleRuntime, TrustBundleRuntimeError, TrustBundleVersionMetadata,
};

/// Maximum PEM file size accepted by the file reload boundary.
pub const MAX_TRUST_BUNDLE_FILE_BYTES: usize = 512 * 1024;
/// Maximum JSON manifest size accepted by the file reload boundary.
pub const MAX_TRUST_BUNDLE_MANIFEST_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustBundleFileManifest {
    pub version: u64,
    pub scope: String,
    pub trust_domain: String,
    pub bundle_sha256: String,
    pub certificate_count: usize,
}

/// Validated file bytes and manifest, before publication to a runtime.
#[derive(Clone, Debug)]
pub struct TrustBundleFileCandidate {
    pub pem_bytes: Vec<u8>,
    pub manifest: TrustBundleFileManifest,
}

#[derive(Debug)]
pub enum TrustBundleFileError {
    InvalidPollInterval,
    ReadFile { path: PathBuf, message: String },
    FileTooLarge { path: PathBuf, max_bytes: usize },
    ManifestInvalid(String),
    SensitivePem,
    Runtime(TrustBundleRuntimeError),
}

impl fmt::Display for TrustBundleFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPollInterval => {
                formatter.write_str("trust_bundle_file_poll_interval_invalid")
            }
            Self::ReadFile { path, message } => {
                write!(
                    formatter,
                    "trust_bundle_file_read:{}:{message}",
                    path.display()
                )
            }
            Self::FileTooLarge { path, max_bytes } => {
                write!(
                    formatter,
                    "trust_bundle_file_too_large:{}:max={max_bytes}",
                    path.display()
                )
            }
            Self::ManifestInvalid(message) => {
                write!(formatter, "trust_bundle_file_manifest_invalid:{message}")
            }
            Self::SensitivePem => formatter.write_str("trust_bundle_file_sensitive_pem"),
            Self::Runtime(error) => write!(formatter, "trust_bundle_file_runtime:{error}"),
        }
    }
}

impl Error for TrustBundleFileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Runtime(error) => Some(error),
            Self::InvalidPollInterval
            | Self::ReadFile { .. }
            | Self::FileTooLarge { .. }
            | Self::ManifestInvalid(_)
            | Self::SensitivePem => None,
        }
    }
}

/// Reload one explicit PEM/manifest pair into the runtime snapshot.
pub fn reload_trust_bundle_file(
    runtime: &MachineTrustBundleRuntime,
    bundle_path: &Path,
    manifest_path: &Path,
) -> Result<TrustBundleVersionMetadata, TrustBundleFileError> {
    let candidate = read_trust_bundle_file(bundle_path, manifest_path)?;
    publish_trust_bundle_file_candidate(runtime, &candidate)
}

/// Publish one already-read and validated file candidate.
///
/// Callers that also need to build another object from the candidate should
/// use this function instead of reading the two source files again. This
/// keeps the manifest, PEM bytes, digest and certificate count from one read
/// together across validation and publication.
pub fn publish_trust_bundle_file_candidate(
    runtime: &MachineTrustBundleRuntime,
    candidate: &TrustBundleFileCandidate,
) -> Result<TrustBundleVersionMetadata, TrustBundleFileError> {
    runtime
        .publish(
            candidate.manifest.version,
            &candidate.manifest.scope,
            &candidate.manifest.trust_domain,
            &candidate.pem_bytes,
            Some(&candidate.manifest.bundle_sha256),
            Some(candidate.manifest.certificate_count),
        )
        .map_err(TrustBundleFileError::Runtime)
}

/// Read and validate one PEM/manifest pair without changing runtime state.
pub fn read_trust_bundle_file(
    bundle_path: &Path,
    manifest_path: &Path,
) -> Result<TrustBundleFileCandidate, TrustBundleFileError> {
    let pem_bytes = read_bounded(bundle_path, MAX_TRUST_BUNDLE_FILE_BYTES)?;
    if pem_bytes
        .windows(b"PRIVATE KEY".len())
        .any(|window| window == b"PRIVATE KEY")
        || pem_bytes
            .windows(b"CERTIFICATE REQUEST".len())
            .any(|window| window == b"CERTIFICATE REQUEST")
    {
        return Err(TrustBundleFileError::SensitivePem);
    }
    let manifest_bytes = read_bounded(manifest_path, MAX_TRUST_BUNDLE_MANIFEST_BYTES)?;
    let manifest: TrustBundleFileManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| TrustBundleFileError::ManifestInvalid(error.to_string()))?;
    Ok(TrustBundleFileCandidate {
        pem_bytes,
        manifest,
    })
}

/// Poll a PEM/manifest pair until the caller requests shutdown.
pub async fn watch_trust_bundle_file(
    runtime: MachineTrustBundleRuntime,
    bundle_path: PathBuf,
    manifest_path: PathBuf,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), TrustBundleFileError> {
    if poll_interval.is_zero() {
        return Err(TrustBundleFileError::InvalidPollInterval);
    }
    let mut ticker = interval(poll_interval);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = ticker.tick() => {
                if let Err(error) = reload_trust_bundle_file(&runtime, &bundle_path, &manifest_path) {
                    tracing::warn!(error = %error, "trust bundle file reload rejected");
                }
            }
        }
    }
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, TrustBundleFileError> {
    let metadata = fs::metadata(path).map_err(|error| TrustBundleFileError::ReadFile {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    if metadata.len() > max_bytes as u64 {
        return Err(TrustBundleFileError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    let bytes = fs::read(path).map_err(|error| TrustBundleFileError::ReadFile {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    if bytes.len() > max_bytes {
        return Err(TrustBundleFileError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(bytes)
}
