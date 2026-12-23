//! Build and enqueue metadata-only private CA CRL refresh tasks.
//!
//! The scheduler input is derived from the validated metadata snapshot built
//! by T5.10. It contains no certificate bytes, PEM, CSR, private key or
//! signing material. This module only persists a task; a worker, signer and
//! CRL distribution path are separate future boundaries.

use anyhow::Error as AnyhowError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::{error::Error, fmt};

use crate::{
    db,
    models::{
        CertificateRevocationListSnapshot, CertificateRevocationListSnapshotError,
        EnqueueSchedulerTaskRequest, EnqueueSchedulerTaskResult,
    },
};

/// Catalog identifier for metadata-only CRL refresh work.
pub const PRIVATE_CA_CRL_REFRESH_TASK_TYPE: &str = "private-ca-crl-refresh";

/// Stable error returned when the source snapshot cannot produce a canonical
/// metadata fingerprint.
pub const PRIVATE_CA_CRL_CANONICAL_FINGERPRINT_INVALID: &str =
    "private_ca_crl_canonical_fingerprint_invalid";

/// Stable error returned when queued task JSON is malformed or has an invalid
/// metadata value.
pub const PRIVATE_CA_CRL_METADATA_INVALID: &str = "private_ca_crl_metadata_invalid";

/// Stable error returned when the enqueue actor is empty or unsafe.
pub const PRIVATE_CA_CRL_ACTOR_INVALID: &str = "private_ca_crl_actor_invalid";

/// Stable error returned when a queued CRL refresh task no longer matches the
/// current trust-domain snapshot.
pub const PRIVATE_CA_CRL_TASK_STALE: &str = "private_ca_crl_task_stale";

/// Stable error returned when the live CRL snapshot cannot be queried or
/// canonicalized for task revalidation.
pub const PRIVATE_CA_CRL_REVALIDATION_FAILED: &str = "private_ca_crl_revalidation_failed";

/// Stable fallback error for scheduler failures outside the known classes.
pub const PRIVATE_CA_CRL_ENQUEUE_FAILED: &str = "private_ca_crl_enqueue_failed";

/// Stable scheduler error classes preserved by the enqueue boundary.
pub const SCHEDULER_TASK_UNKNOWN: &str = "scheduler_task_unknown";
pub const SCHEDULER_TASK_DISABLED: &str = "scheduler_task_disabled";
pub const SCHEDULER_IDEMPOTENCY_CONFLICT: &str = "scheduler_idempotency_conflict";

const MAX_ACTOR_LENGTH: usize = 255;

/// Exact metadata accepted by the CRL refresh task schema.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCaCrlRefreshTaskMetadata {
    pub trust_domain_id: String,
    pub trust_domain: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub snapshot_sha256: String,
    pub revoked_entry_count: u64,
}

/// Stable error classification for source, input and scheduler failures.
#[derive(Debug)]
pub enum PrivateCaCrlRefreshTaskError {
    CanonicalFingerprintInvalid(CertificateRevocationListSnapshotError),
    MetadataInvalid,
    ActorInvalid,
    Scheduler {
        code: &'static str,
        source: AnyhowError,
    },
}

/// Stable failure classification for the metadata-only preparation boundary.
///
/// Metadata errors and stale snapshots are permanent task failures. A live
/// database failure remains a separate category so a caller can retry it
/// without treating an infrastructure fault as stale task metadata.
#[derive(Debug)]
pub enum PrivateCaCrlRefreshTaskPreparationError {
    MetadataInvalid,
    Stale,
    RevalidationFailed(AnyhowError),
}

impl PrivateCaCrlRefreshTaskPreparationError {
    /// Return the stable scheduler error code for this classification.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MetadataInvalid => PRIVATE_CA_CRL_METADATA_INVALID,
            Self::Stale => PRIVATE_CA_CRL_TASK_STALE,
            Self::RevalidationFailed(_) => PRIVATE_CA_CRL_REVALIDATION_FAILED,
        }
    }

    /// Only a database or query failure is retryable by a scheduler caller.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RevalidationFailed(_))
    }
}

impl fmt::Display for PrivateCaCrlRefreshTaskPreparationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlRefreshTaskPreparationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RevalidationFailed(error) => Some(error.root_cause()),
            Self::MetadataInvalid | Self::Stale => None,
        }
    }
}

/// Keep the direct revalidation result stable while preserving the database
/// error as its source for logs and diagnostics.
#[derive(Debug)]
struct PrivateCaCrlRevalidationFailed(AnyhowError);

impl fmt::Display for PrivateCaCrlRevalidationFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(PRIVATE_CA_CRL_REVALIDATION_FAILED)
    }
}

impl Error for PrivateCaCrlRevalidationFailed {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.root_cause())
    }
}

impl PrivateCaCrlRefreshTaskError {
    /// Return the stable code suitable for logs and scheduler failure state.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::CanonicalFingerprintInvalid(_) => PRIVATE_CA_CRL_CANONICAL_FINGERPRINT_INVALID,
            Self::MetadataInvalid => PRIVATE_CA_CRL_METADATA_INVALID,
            Self::ActorInvalid => PRIVATE_CA_CRL_ACTOR_INVALID,
            Self::Scheduler { code, .. } => code,
        }
    }

    /// Return the scheduler code when the underlying scheduler classified it.
    pub const fn scheduler_code(&self) -> Option<&'static str> {
        match self {
            Self::Scheduler { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl fmt::Display for PrivateCaCrlRefreshTaskError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for PrivateCaCrlRefreshTaskError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalFingerprintInvalid(error) => Some(error),
            Self::Scheduler { source, .. } => Some(source.root_cause()),
            Self::MetadataInvalid | Self::ActorInvalid => None,
        }
    }
}

/// Parse and validate the exact metadata payload accepted by the task schema.
pub fn parse_private_ca_crl_refresh_task_input(
    input: &Value,
) -> Result<PrivateCaCrlRefreshTaskMetadata, PrivateCaCrlRefreshTaskError> {
    let metadata: PrivateCaCrlRefreshTaskMetadata = serde_json::from_value(input.clone())
        .map_err(|_| PrivateCaCrlRefreshTaskError::MetadataInvalid)?;
    validate_metadata(&metadata)?;
    Ok(metadata)
}

/// Parse task input and classify malformed metadata for the preparation
/// boundary. This synchronous step performs no database work.
pub fn validate_private_ca_crl_refresh_task_input(
    input: &Value,
) -> Result<PrivateCaCrlRefreshTaskMetadata, PrivateCaCrlRefreshTaskPreparationError> {
    parse_private_ca_crl_refresh_task_input(input)
        .map_err(|_| PrivateCaCrlRefreshTaskPreparationError::MetadataInvalid)
}

fn validate_metadata(
    metadata: &PrivateCaCrlRefreshTaskMetadata,
) -> Result<(), PrivateCaCrlRefreshTaskError> {
    if metadata.trust_domain_id.trim().is_empty()
        || metadata.trust_domain.trim().is_empty()
        || metadata
            .tenant_id
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        || metadata
            .organization_id
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        || !is_sha256(&metadata.snapshot_sha256)
    {
        return Err(PrivateCaCrlRefreshTaskError::MetadataInvalid);
    }
    Ok(())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn revalidation_failed(source: AnyhowError) -> AnyhowError {
    AnyhowError::new(PrivateCaCrlRevalidationFailed(source))
}

fn is_stale_domain_error(error: &AnyhowError) -> bool {
    matches!(
        error.root_cause().to_string().as_str(),
        "private_ca_trust_domain_not_active" | "private_ca_trust_domain_id_invalid"
    )
}

fn metadata_from_snapshot(
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<PrivateCaCrlRefreshTaskMetadata, PrivateCaCrlRefreshTaskError> {
    // Validate before hashing so malformed source metadata never becomes a
    // durable task. `canonical_sha256` validates again at the hash boundary.
    snapshot
        .validate()
        .map_err(PrivateCaCrlRefreshTaskError::CanonicalFingerprintInvalid)?;
    let snapshot_sha256 = snapshot
        .canonical_sha256()
        .map_err(PrivateCaCrlRefreshTaskError::CanonicalFingerprintInvalid)?;
    let metadata = PrivateCaCrlRefreshTaskMetadata {
        trust_domain_id: snapshot.trust_domain_id.clone(),
        trust_domain: snapshot.trust_domain.clone(),
        tenant_id: snapshot.tenant_id.clone(),
        organization_id: snapshot.organization_id.clone(),
        snapshot_sha256,
        revoked_entry_count: snapshot.entries.len() as u64,
    };
    validate_metadata(&metadata)?;
    Ok(metadata)
}

/// Build the strict metadata-only JSON persisted in a CRL refresh task.
pub fn build_private_ca_crl_refresh_task_input(
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<Value, PrivateCaCrlRefreshTaskError> {
    let metadata = metadata_from_snapshot(snapshot)?;
    serde_json::to_value(metadata).map_err(|_| PrivateCaCrlRefreshTaskError::MetadataInvalid)
}

/// Return the stable key for one trust-domain snapshot fingerprint.
pub fn private_ca_crl_refresh_idempotency_key(
    snapshot: &CertificateRevocationListSnapshot,
) -> Result<String, PrivateCaCrlRefreshTaskError> {
    let metadata = metadata_from_snapshot(snapshot)?;
    Ok(format!(
        "private-ca-crl:{}:{}",
        metadata.trust_domain_id, metadata.snapshot_sha256
    ))
}

/// Revalidate parsed CRL refresh metadata against the current database
/// snapshot for its trust domain.
///
/// The query returns metadata only. A task is accepted only when the current
/// trust-domain ID/name, Tenant/Organization scope, canonical snapshot digest
/// and revoked-entry count all match the queued metadata. Missing or disabled
/// domains and any mismatch are stale. Database/query failures are kept as a
/// separate stable revalidation error.
pub async fn revalidate_private_ca_crl_refresh_task(
    pool: &PgPool,
    metadata: &PrivateCaCrlRefreshTaskMetadata,
) -> anyhow::Result<CertificateRevocationListSnapshot> {
    let current_snapshot = match db::list_certificate_revocation_list_snapshot(
        pool,
        &metadata.trust_domain_id,
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(error) if is_stale_domain_error(&error) => {
            return Err(anyhow::anyhow!(PRIVATE_CA_CRL_TASK_STALE));
        }
        Err(error) => return Err(revalidation_failed(error)),
    };

    let current_metadata = metadata_from_snapshot(&current_snapshot)
        .map_err(|error| revalidation_failed(AnyhowError::new(error)))?;
    if *metadata != current_metadata {
        return Err(anyhow::anyhow!(PRIVATE_CA_CRL_TASK_STALE));
    }
    Ok(current_snapshot)
}

/// Prepare one queued CRL refresh task for a future executor boundary.
///
/// This function only parses task input and revalidates the current metadata
/// snapshot. It does not claim or update a scheduler task, generate or sign a
/// CRL, call a CA, or read certificate bytes, PEM, CSR or private keys.
pub async fn prepare_private_ca_crl_refresh_task(
    pool: &PgPool,
    input: &Value,
) -> Result<CertificateRevocationListSnapshot, PrivateCaCrlRefreshTaskPreparationError> {
    let metadata = validate_private_ca_crl_refresh_task_input(input)?;
    revalidate_private_ca_crl_refresh_task(pool, &metadata)
        .await
        .map_err(|error| {
            if error.root_cause().to_string() == PRIVATE_CA_CRL_TASK_STALE {
                PrivateCaCrlRefreshTaskPreparationError::Stale
            } else {
                PrivateCaCrlRefreshTaskPreparationError::RevalidationFailed(error)
            }
        })
}

fn normalize_actor(actor: &str) -> Result<String, PrivateCaCrlRefreshTaskError> {
    let actor = actor.trim();
    if actor.is_empty() || actor.len() > MAX_ACTOR_LENGTH || actor.chars().any(char::is_control) {
        return Err(PrivateCaCrlRefreshTaskError::ActorInvalid);
    }
    Ok(actor.to_owned())
}

fn classify_scheduler_error(source: AnyhowError) -> PrivateCaCrlRefreshTaskError {
    let code = match source.to_string().as_str() {
        "scheduler_task_unknown" => SCHEDULER_TASK_UNKNOWN,
        "scheduler_task_disabled" => SCHEDULER_TASK_DISABLED,
        "scheduler_idempotency_conflict" => SCHEDULER_IDEMPOTENCY_CONFLICT,
        _ => PRIVATE_CA_CRL_ENQUEUE_FAILED,
    };
    PrivateCaCrlRefreshTaskError::Scheduler { code, source }
}

/// Enqueue one metadata-only CRL refresh task through the persistent scheduler.
pub async fn enqueue_private_ca_crl_refresh_task(
    pool: &PgPool,
    snapshot: &CertificateRevocationListSnapshot,
    actor: &str,
) -> Result<EnqueueSchedulerTaskResult, PrivateCaCrlRefreshTaskError> {
    let actor = normalize_actor(actor)?;
    let input = build_private_ca_crl_refresh_task_input(snapshot)?;
    let idempotency_key = private_ca_crl_refresh_idempotency_key(snapshot)?;
    let request = EnqueueSchedulerTaskRequest {
        task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
        input,
        idempotency_key: Some(idempotency_key),
    };
    db::enqueue_scheduler_task(pool, &request, &actor)
        .await
        .map_err(classify_scheduler_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CertificateRevocationListEntry;
    use chrono::NaiveDateTime;

    fn snapshot() -> CertificateRevocationListSnapshot {
        CertificateRevocationListSnapshot::new(
            "domain-1".to_owned(),
            "example.test".to_owned(),
            Some("tenant-1".to_owned()),
            Some("organization-1".to_owned()),
            vec![CertificateRevocationListEntry {
                id: "revocation-1".to_owned(),
                tenant_id: Some("tenant-1".to_owned()),
                organization_id: Some("organization-1".to_owned()),
                trust_domain_id: "domain-1".to_owned(),
                trust_domain: "example.test".to_owned(),
                certificate_id: "certificate-1".to_owned(),
                serial_number: "serial-1".to_owned(),
                certificate_sha256: "a".repeat(64),
                revoked_at: NaiveDateTime::parse_from_str(
                    "2026-12-25T17:30:00",
                    "%Y-%m-%dT%H:%M:%S",
                )
                .expect("fixed time is valid"),
                reason: "keyCompromise".to_owned(),
            }],
        )
    }

    #[test]
    fn input_and_idempotency_key_are_metadata_only_and_stable() {
        let snapshot = snapshot();
        let input = build_private_ca_crl_refresh_task_input(&snapshot).expect("input is valid");
        assert_eq!(input["trust_domain_id"], "domain-1");
        assert_eq!(input["trust_domain"], "example.test");
        assert_eq!(input["tenant_id"], "tenant-1");
        assert_eq!(input["organization_id"], "organization-1");
        assert_eq!(input["revoked_entry_count"], 1);
        let digest = input["snapshot_sha256"]
            .as_str()
            .expect("digest is a string");
        assert!(is_sha256(digest));
        assert_eq!(
            private_ca_crl_refresh_idempotency_key(&snapshot).expect("key is valid"),
            format!("private-ca-crl:domain-1:{digest}")
        );
        for forbidden in [
            "cert_bytes",
            "certificate_pem",
            "der",
            "csr",
            "private_key",
            "signing_material",
        ] {
            assert!(!input
                .as_object()
                .expect("object input")
                .contains_key(forbidden));
        }
    }

    #[test]
    fn malformed_snapshot_and_task_metadata_fail_closed() {
        let mut invalid_snapshot = snapshot();
        invalid_snapshot.entries[0].certificate_sha256 = "A".repeat(64);
        let error = build_private_ca_crl_refresh_task_input(&invalid_snapshot)
            .expect_err("invalid canonical source must fail");
        assert_eq!(error.code(), PRIVATE_CA_CRL_CANONICAL_FINGERPRINT_INVALID);

        let mut input = build_private_ca_crl_refresh_task_input(&snapshot()).expect("input");
        input["extra"] = serde_json::json!(true);
        let error = parse_private_ca_crl_refresh_task_input(&input)
            .expect_err("unknown task metadata must fail");
        assert_eq!(error.code(), PRIVATE_CA_CRL_METADATA_INVALID);
    }

    #[test]
    fn empty_actor_and_scheduler_errors_have_stable_classes() {
        assert_eq!(
            normalize_actor(" \n\t ").unwrap_err().code(),
            PRIVATE_CA_CRL_ACTOR_INVALID
        );
        assert_eq!(
            classify_scheduler_error(anyhow::anyhow!("scheduler_task_unknown")).code(),
            SCHEDULER_TASK_UNKNOWN
        );
        assert_eq!(
            classify_scheduler_error(anyhow::anyhow!("scheduler_task_disabled")).code(),
            SCHEDULER_TASK_DISABLED
        );
        assert_eq!(
            classify_scheduler_error(anyhow::anyhow!("scheduler_idempotency_conflict")).code(),
            SCHEDULER_IDEMPOTENCY_CONFLICT
        );
    }
}
