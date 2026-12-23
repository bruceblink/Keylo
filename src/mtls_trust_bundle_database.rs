//! Explicit database selection and runtime publication for trust bundles.
//!
//! The database stores trust-bundle metadata only. Callers provide the PEM
//! bytes for the exact version they selected. This module compares those bytes
//! with the active database row before publishing a validated runtime snapshot;
//! it never stores PEM, starts a watcher, or chooses a latest/default version.

use anyhow::Error as AnyhowError;
use sqlx::PgPool;
use std::{error::Error, fmt};

use crate::{
    db,
    models::TrustBundleVersion,
    mtls_trust_bundle::TrustBundleError,
    mtls_trust_bundle_runtime::{
        MachineTrustBundleRuntime, TrustBundleRuntimeError, TrustBundleVersionMetadata,
    },
};

/// A database row and the runtime metadata produced from its verified PEM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedTrustBundle {
    pub record: TrustBundleVersion,
    pub metadata: TrustBundleVersionMetadata,
}

/// Errors returned by explicit database-to-runtime trust publication.
#[derive(Debug)]
pub enum TrustBundleDatabaseRuntimeError {
    Database(AnyhowError),
    NotFound {
        organization_id: Option<String>,
        trust_domain: String,
        version: i64,
    },
    InvalidMetadata(&'static str),
    Runtime(TrustBundleRuntimeError),
}

impl fmt::Display for TrustBundleDatabaseRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "trust_bundle_database:{error}"),
            Self::NotFound {
                organization_id,
                trust_domain,
                version,
            } => write!(
                formatter,
                "trust_bundle_database_version_not_found:organization={};domain={trust_domain};version={version}",
                organization_id.as_deref().unwrap_or("platform")
            ),
            Self::InvalidMetadata(field) => {
                write!(formatter, "trust_bundle_database_metadata_invalid:{field}")
            }
            Self::Runtime(error) => write!(formatter, "trust_bundle_runtime:{error}"),
        }
    }
}

impl Error for TrustBundleDatabaseRuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error.as_ref()),
            Self::Runtime(error) => Some(error),
            Self::NotFound { .. } | Self::InvalidMetadata(_) => None,
        }
    }
}

/// Select and publish one explicitly requested active trust-bundle version.
///
/// `organization_id = None` selects the platform scope. The database query
/// requires the exact version and a currently valid `active` row. The supplied
/// PEM must match that row's digest and certificate count. Failed validation or
/// runtime publication leaves the current snapshot unchanged.
pub async fn publish_active_trust_bundle(
    pool: &PgPool,
    runtime: &MachineTrustBundleRuntime,
    organization_id: Option<&str>,
    trust_domain: &str,
    version: i64,
    pem_bytes: &[u8],
) -> Result<PublishedTrustBundle, TrustBundleDatabaseRuntimeError> {
    if version <= 0 {
        return Err(TrustBundleDatabaseRuntimeError::InvalidMetadata("version"));
    }
    let record =
        db::select_active_trust_bundle_version(pool, organization_id, trust_domain, version)
            .await
            .map_err(TrustBundleDatabaseRuntimeError::Database)?
            .ok_or_else(|| TrustBundleDatabaseRuntimeError::NotFound {
                organization_id: organization_id.map(str::to_owned),
                trust_domain: trust_domain.trim().to_ascii_lowercase(),
                version,
            })?;
    if record.version <= 0 {
        return Err(TrustBundleDatabaseRuntimeError::InvalidMetadata("version"));
    }
    if record.certificate_count < 0 {
        return Err(TrustBundleDatabaseRuntimeError::InvalidMetadata(
            "certificate_count",
        ));
    }
    let scope = record.organization_id.as_deref().unwrap_or("platform");
    let metadata = runtime
        .publish(
            record.version as u64,
            scope,
            &record.trust_domain,
            pem_bytes,
            Some(&record.bundle_sha256),
            Some(record.certificate_count as usize),
        )
        .map_err(map_runtime_error)?;
    Ok(PublishedTrustBundle { record, metadata })
}

fn map_runtime_error(error: TrustBundleRuntimeError) -> TrustBundleDatabaseRuntimeError {
    match error {
        TrustBundleRuntimeError::Bundle(TrustBundleError::Sha256Mismatch { .. }) => {
            TrustBundleDatabaseRuntimeError::InvalidMetadata("bundle_sha256")
        }
        TrustBundleRuntimeError::Bundle(TrustBundleError::CertificateCountMismatch { .. }) => {
            TrustBundleDatabaseRuntimeError::InvalidMetadata("certificate_count")
        }
        other => TrustBundleDatabaseRuntimeError::Runtime(other),
    }
}
