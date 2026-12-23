//! Build and enqueue metadata-only private CA certificate renewal tasks.
//!
//! This boundary accepts only the read-only `CertificateRenewalCandidate`
//! returned by the renewal query. It never accepts certificate bytes, a CSR,
//! private key material, or signer credentials.

use chrono::{DateTime, NaiveDateTime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::{error::Error, fmt};

use crate::{
    db,
    models::{
        CertificateRenewalCandidate, EnqueueSchedulerTaskRequest, EnqueueSchedulerTaskResult,
    },
};

/// Catalog identifier reserved for certificate renewal work.
pub const PRIVATE_CA_RENEWAL_TASK_TYPE: &str = "private-ca-certificate-renewal";

/// Stable error returned when a renewal task input cannot be parsed or
/// validated before any database work starts.
pub const PRIVATE_CA_RENEWAL_METADATA_INVALID: &str = "private_ca_renewal_metadata_invalid";

/// Stable error returned when a parsed renewal task no longer matches live DB
/// state or falls outside the certificate validity window.
pub const PRIVATE_CA_RENEWAL_TASK_STALE: &str = "private_ca_renewal_task_stale";

/// Stable error returned when live metadata revalidation cannot complete.
pub const PRIVATE_CA_RENEWAL_REVALIDATION_FAILED: &str = "private_ca_renewal_revalidation_failed";

/// Parsed metadata for one private CA certificate renewal task.
///
/// This value contains only the ten fields emitted by
/// [`build_certificate_renewal_task_input`]. It is an in-memory preflight
/// result; it does not prove that the referenced certificate still exists or
/// remains eligible in the database.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateRenewalTaskMetadata {
    pub certificate_id: String,
    pub order_id: String,
    pub profile_id: String,
    pub trust_domain_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub subject: String,
    pub serial_number: String,
    pub certificate_sha256: String,
    pub not_after: String,
}

/// Stable error returned for every malformed renewal metadata payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateRenewalTaskMetadataError {
    Invalid,
}

impl fmt::Display for CertificateRenewalTaskMetadataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => formatter.write_str(PRIVATE_CA_RENEWAL_METADATA_INVALID),
        }
    }
}

impl Error for CertificateRenewalTaskMetadataError {}

/// Failure classification for the metadata-only renewal execution boundary.
///
/// Metadata errors and stale rows are permanent task failures. Database or
/// connection failures remain a separate category so a caller can retry them
/// without treating an infrastructure fault as stale certificate metadata.
#[derive(Debug)]
pub enum CertificateRenewalTaskPreparationError {
    MetadataInvalid(CertificateRenewalTaskMetadataError),
    Stale,
    RevalidationFailed(anyhow::Error),
}

impl CertificateRenewalTaskPreparationError {
    /// Return the stable scheduler error code for this classification.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MetadataInvalid(_) => PRIVATE_CA_RENEWAL_METADATA_INVALID,
            Self::Stale => PRIVATE_CA_RENEWAL_TASK_STALE,
            Self::RevalidationFailed(_) => PRIVATE_CA_RENEWAL_REVALIDATION_FAILED,
        }
    }

    /// Only an infrastructure failure is retryable by a scheduler caller.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RevalidationFailed(_))
    }
}

impl fmt::Display for CertificateRenewalTaskPreparationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CertificateRenewalTaskPreparationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MetadataInvalid(error) => Some(error),
            Self::RevalidationFailed(error) => Some(error.root_cause()),
            Self::Stale => None,
        }
    }
}

/// Parse and validate the exact metadata payload emitted for renewal tasks.
///
/// Serde rejects missing fields, wrong JSON types, and unknown fields before
/// the semantic checks run. This function only performs local validation and
/// never reads the database or contacts a CA.
pub fn parse_certificate_renewal_task_input(
    input: &Value,
) -> Result<CertificateRenewalTaskMetadata, CertificateRenewalTaskMetadataError> {
    let metadata: CertificateRenewalTaskMetadata = serde_json::from_value(input.clone())
        .map_err(|_| CertificateRenewalTaskMetadataError::Invalid)?;
    validate_certificate_renewal_task_metadata(&metadata)?;
    Ok(metadata)
}

/// Validate task input and classify malformed metadata for an execution
/// caller. This synchronous step performs no database work and is shared by
/// the async preparation boundary below.
pub fn validate_certificate_renewal_task_input(
    input: &Value,
) -> Result<CertificateRenewalTaskMetadata, CertificateRenewalTaskPreparationError> {
    parse_certificate_renewal_task_input(input)
        .map_err(CertificateRenewalTaskPreparationError::MetadataInvalid)
}

fn validate_certificate_renewal_task_metadata(
    metadata: &CertificateRenewalTaskMetadata,
) -> Result<(), CertificateRenewalTaskMetadataError> {
    for value in [
        &metadata.certificate_id,
        &metadata.order_id,
        &metadata.profile_id,
        &metadata.trust_domain_id,
        &metadata.subject,
        &metadata.serial_number,
    ] {
        if value.is_empty() {
            return Err(CertificateRenewalTaskMetadataError::Invalid);
        }
    }
    if metadata.tenant_id.as_deref().is_some_and(str::is_empty)
        || metadata
            .organization_id
            .as_deref()
            .is_some_and(str::is_empty)
    {
        return Err(CertificateRenewalTaskMetadataError::Invalid);
    }
    if metadata.certificate_sha256.len() != 64
        || !metadata
            .certificate_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CertificateRenewalTaskMetadataError::Invalid);
    }
    if !is_rfc_like_not_after(&metadata.not_after) {
        return Err(CertificateRenewalTaskMetadataError::Invalid);
    }
    Ok(())
}

fn is_rfc_like_not_after(value: &str) -> bool {
    DateTime::parse_from_rfc3339(value).is_ok()
        || NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").is_ok()
}

fn parse_not_after(value: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .or_else(|| {
            DateTime::parse_from_rfc3339(value)
                .ok()
                .map(|date_time| date_time.naive_utc())
        })
}

/// Revalidate parsed renewal metadata in one Global transaction.
///
/// A task is accepted only when all certificate and parent graph metadata
/// still match, the certificate is issued and currently valid, and no
/// revocation exists. Stale rows return the stable
/// `private_ca_renewal_task_stale` error. The query remains metadata-only and
/// never calls a signer or CA.
pub async fn revalidate_certificate_renewal_task(
    pool: &PgPool,
    metadata: &CertificateRenewalTaskMetadata,
    as_of: NaiveDateTime,
) -> anyhow::Result<CertificateRenewalCandidate> {
    let not_after = parse_not_after(&metadata.not_after)
        .ok_or_else(|| anyhow::anyhow!(PRIVATE_CA_RENEWAL_TASK_STALE))?;
    let params = db::private_ca::CertificateRenewalRevalidationParams {
        certificate_id: &metadata.certificate_id,
        order_id: &metadata.order_id,
        profile_id: &metadata.profile_id,
        trust_domain_id: &metadata.trust_domain_id,
        tenant_id: metadata.tenant_id.as_deref(),
        organization_id: metadata.organization_id.as_deref(),
        subject: &metadata.subject,
        serial_number: &metadata.serial_number,
        certificate_sha256: &metadata.certificate_sha256,
        not_after,
    };
    db::private_ca::revalidate_certificate_renewal_candidate(pool, params, as_of)
        .await?
        .ok_or_else(|| anyhow::anyhow!(PRIVATE_CA_RENEWAL_TASK_STALE))
}

/// Prepare one queued renewal task for a future signer/executor boundary.
///
/// The caller must obtain the input through the persistent scheduler claim
/// path. This function only parses the task `input`, revalidates current
/// metadata in PostgreSQL, and returns the current candidate. It does not
/// claim, renew, complete, or requeue a task; it never changes `available_at`
/// or fencing state and never calls a CA or signer.
pub async fn prepare_certificate_renewal_task(
    pool: &PgPool,
    input: &Value,
    as_of: NaiveDateTime,
) -> Result<CertificateRenewalCandidate, CertificateRenewalTaskPreparationError> {
    let metadata = validate_certificate_renewal_task_input(input)?;
    revalidate_certificate_renewal_task(pool, &metadata, as_of)
        .await
        .map_err(|error| {
            if error.to_string() == PRIVATE_CA_RENEWAL_TASK_STALE {
                CertificateRenewalTaskPreparationError::Stale
            } else {
                CertificateRenewalTaskPreparationError::RevalidationFailed(error)
            }
        })
}

#[derive(Debug, Serialize)]
struct CertificateRenewalTaskInput<'a> {
    certificate_id: &'a str,
    order_id: &'a str,
    profile_id: &'a str,
    trust_domain_id: &'a str,
    tenant_id: &'a Option<String>,
    organization_id: &'a Option<String>,
    subject: &'a str,
    serial_number: &'a str,
    certificate_sha256: &'a str,
    not_after: String,
}

fn format_not_after(not_after: NaiveDateTime) -> String {
    not_after.format("%Y-%m-%dT%H:%M:%S%.f").to_string()
}

/// Construct the exact metadata payload accepted by the renewal task schema.
pub fn build_certificate_renewal_task_input(candidate: &CertificateRenewalCandidate) -> Value {
    let input = CertificateRenewalTaskInput {
        certificate_id: &candidate.id,
        order_id: &candidate.order_id,
        profile_id: &candidate.profile_id,
        trust_domain_id: &candidate.trust_domain_id,
        tenant_id: &candidate.tenant_id,
        organization_id: &candidate.organization_id,
        subject: &candidate.subject,
        serial_number: &candidate.serial_number,
        certificate_sha256: &candidate.certificate_sha256,
        not_after: format_not_after(candidate.not_after),
    };
    serde_json::to_value(input).expect("certificate renewal task input is serializable")
}

/// Return the stable key for one certificate validity window.
pub fn certificate_renewal_idempotency_key(candidate: &CertificateRenewalCandidate) -> String {
    format!(
        "private-ca-renewal:{}:{}",
        candidate.id,
        format_not_after(candidate.not_after)
    )
}

/// Enqueue one metadata-only renewal task through the persistent scheduler.
pub async fn enqueue_certificate_renewal_task(
    pool: &PgPool,
    candidate: &CertificateRenewalCandidate,
    actor: &str,
) -> anyhow::Result<EnqueueSchedulerTaskResult> {
    let request = EnqueueSchedulerTaskRequest {
        task_type: PRIVATE_CA_RENEWAL_TASK_TYPE.to_owned(),
        input: build_certificate_renewal_task_input(candidate),
        idempotency_key: Some(certificate_renewal_idempotency_key(candidate)),
    };
    db::enqueue_scheduler_task(pool, &request, actor).await
}
