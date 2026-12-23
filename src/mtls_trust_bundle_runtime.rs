//! Explicit runtime replacement for validated trust bundle versions.
//!
//! The container only accepts an explicit, increasing version after the PEM
//! bytes pass `mtls_trust_bundle` validation. It does not watch files, query
//! the database, or distribute updates between processes.

use crate::mtls_trust_bundle::{load_pem_bundle, TrustBundleError, TrustBundleMetadata};
use rustls::RootCertStore;
use std::{
    fmt,
    sync::{Arc, RwLock},
};

/// Metadata for one accepted runtime trust bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustBundleVersionMetadata {
    pub version: u64,
    pub scope: String,
    pub trust_domain: String,
    pub bundle: TrustBundleMetadata,
}

/// A read-only snapshot that can be passed to a Rustls verifier builder.
#[derive(Clone, Debug)]
pub struct TrustBundleSnapshot {
    pub roots: Arc<RootCertStore>,
    pub metadata: TrustBundleVersionMetadata,
}

#[derive(Clone, Debug)]
struct BundleState {
    roots: Arc<RootCertStore>,
    metadata: TrustBundleVersionMetadata,
}

/// Thread-safe, explicit trust bundle version container.
#[derive(Clone, Debug, Default)]
pub struct MachineTrustBundleRuntime {
    state: Arc<RwLock<Option<BundleState>>>,
}

impl MachineTrustBundleRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and atomically publish one newer bundle version.
    pub fn publish(
        &self,
        version: u64,
        scope: &str,
        trust_domain: &str,
        pem_bytes: &[u8],
        expected_sha256: Option<&str>,
        expected_count: Option<usize>,
    ) -> Result<TrustBundleVersionMetadata, TrustBundleRuntimeError> {
        if version == 0 {
            return Err(TrustBundleRuntimeError::InvalidVersion);
        }
        let scope = normalize_scope(scope)?;
        let trust_domain = normalize_trust_domain(trust_domain)?;
        let (roots, bundle) = load_pem_bundle(pem_bytes, expected_sha256, expected_count)
            .map_err(TrustBundleRuntimeError::Bundle)?;
        let metadata = TrustBundleVersionMetadata {
            version,
            scope,
            trust_domain,
            bundle,
        };

        let mut state = self
            .state
            .write()
            .map_err(|_| TrustBundleRuntimeError::StateUnavailable)?;
        if let Some(current) = state.as_ref() {
            if metadata.scope != current.metadata.scope {
                return Err(TrustBundleRuntimeError::ScopeMismatch);
            }
            if metadata.trust_domain != current.metadata.trust_domain {
                return Err(TrustBundleRuntimeError::TrustDomainMismatch);
            }
            if metadata.version <= current.metadata.version {
                return Err(TrustBundleRuntimeError::StaleVersion {
                    current: current.metadata.version,
                    requested: metadata.version,
                });
            }
        }
        *state = Some(BundleState {
            roots: Arc::new(roots),
            metadata: metadata.clone(),
        });
        Ok(metadata)
    }

    /// Return the current immutable bundle snapshot, if one has been published.
    pub fn snapshot(&self) -> Result<Option<TrustBundleSnapshot>, TrustBundleRuntimeError> {
        let state = self
            .state
            .read()
            .map_err(|_| TrustBundleRuntimeError::StateUnavailable)?;
        Ok(state.as_ref().map(|current| TrustBundleSnapshot {
            roots: current.roots.clone(),
            metadata: current.metadata.clone(),
        }))
    }

    /// Restore the previous snapshot when one listener apply failed.
    ///
    /// The version guard prevents this recovery path from overwriting a newer
    /// publication made by another owner. The file watcher is expected to be
    /// the sole publisher for its runtime; a guarded no-op is safer if that
    /// ownership assumption is violated.
    pub fn restore_snapshot_if_current(
        &self,
        failed_version: u64,
        previous: Option<TrustBundleSnapshot>,
    ) -> Result<bool, TrustBundleRuntimeError> {
        let mut state = self
            .state
            .write()
            .map_err(|_| TrustBundleRuntimeError::StateUnavailable)?;
        let Some(current) = state.as_ref() else {
            return Ok(false);
        };
        if current.metadata.version != failed_version {
            return Ok(false);
        }
        *state = previous.map(|snapshot| BundleState {
            roots: snapshot.roots,
            metadata: snapshot.metadata,
        });
        Ok(true)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrustBundleRuntimeError {
    InvalidVersion,
    InvalidScope,
    InvalidTrustDomain,
    ScopeMismatch,
    TrustDomainMismatch,
    StaleVersion { current: u64, requested: u64 },
    Bundle(TrustBundleError),
    StateUnavailable,
}

impl fmt::Display for TrustBundleRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion => formatter.write_str("trust_bundle_version_invalid"),
            Self::InvalidScope => formatter.write_str("trust_bundle_scope_invalid"),
            Self::InvalidTrustDomain => formatter.write_str("trust_bundle_trust_domain_invalid"),
            Self::ScopeMismatch => formatter.write_str("trust_bundle_scope_mismatch"),
            Self::TrustDomainMismatch => formatter.write_str("trust_bundle_trust_domain_mismatch"),
            Self::StaleVersion { current, requested } => write!(
                formatter,
                "trust_bundle_version_stale:current={current};requested={requested}"
            ),
            Self::Bundle(error) => write!(formatter, "{error}"),
            Self::StateUnavailable => formatter.write_str("trust_bundle_runtime_state_unavailable"),
        }
    }
}

impl std::error::Error for TrustBundleRuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bundle(error) => Some(error),
            _ => None,
        }
    }
}

fn normalize_scope(value: &str) -> Result<String, TrustBundleRuntimeError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        return Err(TrustBundleRuntimeError::InvalidScope);
    }
    Ok(value.to_owned())
}

fn normalize_trust_domain(value: &str) -> Result<String, TrustBundleRuntimeError> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 253
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
        || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
    {
        return Err(TrustBundleRuntimeError::InvalidTrustDomain);
    }
    Ok(value)
}
