//! Build and enqueue metadata-only private CA certificate renewal tasks.
//!
//! This boundary accepts only the read-only `CertificateRenewalCandidate`
//! returned by the renewal query. It never accepts certificate bytes, a CSR,
//! private key material, or signer credentials.

use chrono::{DateTime, Duration, NaiveDateTime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::{error::Error, fmt};

use crate::{
    db,
    models::{
        CertificateRenewalCandidate, EnqueueSchedulerTaskRequest, EnqueueSchedulerTaskResult,
        SchedulerTaskSummary,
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

/// Stable error returned when a batch enqueue actor is empty, oversized or
/// contains control characters.
pub const PRIVATE_CA_RENEWAL_ACTOR_INVALID: &str = "private_ca_renewal_actor_invalid";

/// Stable error returned when listing due certificates cannot complete.
pub const PRIVATE_CA_RENEWAL_LIST_FAILED: &str = "private_ca_renewal_list_failed";

/// Stable fallback error returned when one due certificate cannot be enqueued.
pub const PRIVATE_CA_RENEWAL_ENQUEUE_FAILED: &str = "private_ca_renewal_enqueue_failed";

const MAX_RENEWAL_ACTOR_LENGTH: usize = 255;

/// Per-certificate outcome produced by the batch enqueue boundary.
#[derive(Clone, Debug, Serialize)]
pub struct CertificateRenewalTaskEnqueueResult {
    /// The metadata row selected by the due query. It never contains bytes or
    /// private key material.
    pub candidate: CertificateRenewalCandidate,
    /// The persistent task summary returned by the scheduler.
    pub task: SchedulerTaskSummary,
    /// Whether the task was inserted or already existed with the same input.
    pub disposition: CertificateRenewalTaskEnqueueDisposition,
}

/// Stable per-item classification for a batch enqueue result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateRenewalTaskEnqueueDisposition {
    Created,
    Idempotent,
}

/// Report for one due-certificate enqueue pass.
///
/// `results` preserves the database query's `(not_after, id)` order. The
/// function returns this report only after every selected candidate succeeds;
/// an error stops the pass at the first failed candidate and no success report
/// is returned for the incomplete pass. Tasks already committed before that
/// failure remain durable and can be observed by a later idempotent pass.
#[derive(Clone, Debug, Serialize)]
pub struct CertificateRenewalTaskEnqueueReport {
    pub requested_limit: i64,
    pub selected: usize,
    pub created: usize,
    pub idempotent: usize,
    pub results: Vec<CertificateRenewalTaskEnqueueResult>,
}

/// Stable failure classification for the batch renewal scheduler boundary.
#[derive(Debug)]
pub enum CertificateRenewalTaskBatchError {
    ActorInvalid,
    WindowInvalid,
    LimitInvalid,
    ListFailed(anyhow::Error),
    EnqueueFailed {
        code: &'static str,
        certificate_id: String,
        source: anyhow::Error,
    },
}

impl CertificateRenewalTaskBatchError {
    /// Return the stable error code exposed to scheduler callers.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ActorInvalid => PRIVATE_CA_RENEWAL_ACTOR_INVALID,
            Self::WindowInvalid => "private_ca_renewal_window_invalid",
            Self::LimitInvalid => "private_ca_renewal_limit_invalid",
            Self::ListFailed(_) => PRIVATE_CA_RENEWAL_LIST_FAILED,
            Self::EnqueueFailed { code, .. } => code,
        }
    }
}

impl fmt::Display for CertificateRenewalTaskBatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CertificateRenewalTaskBatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ListFailed(error) => Some(error.root_cause()),
            Self::EnqueueFailed { source, .. } => Some(source.root_cause()),
            Self::ActorInvalid | Self::WindowInvalid | Self::LimitInvalid => None,
        }
    }
}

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

fn normalize_batch_actor(actor: &str) -> Result<String, CertificateRenewalTaskBatchError> {
    let value = actor.trim();
    if value.is_empty()
        || value.len() > MAX_RENEWAL_ACTOR_LENGTH
        || value.chars().any(char::is_control)
    {
        return Err(CertificateRenewalTaskBatchError::ActorInvalid);
    }
    Ok(value.to_owned())
}

fn validate_batch_window(
    as_of: NaiveDateTime,
    renew_before: Duration,
) -> Result<(), CertificateRenewalTaskBatchError> {
    if renew_before < Duration::zero() || as_of.checked_add_signed(renew_before).is_none() {
        return Err(CertificateRenewalTaskBatchError::WindowInvalid);
    }
    Ok(())
}

fn validate_batch_limit(limit: i64) -> Result<(), CertificateRenewalTaskBatchError> {
    if !(1..=1000).contains(&limit) {
        return Err(CertificateRenewalTaskBatchError::LimitInvalid);
    }
    Ok(())
}

fn stable_scheduler_error_code(error: &anyhow::Error) -> Option<&'static str> {
    match error.to_string().as_str() {
        "scheduler_task_type_invalid" => Some("scheduler_task_type_invalid"),
        "scheduler_idempotency_key_invalid" => Some("scheduler_idempotency_key_invalid"),
        "scheduler_input_object_required" => Some("scheduler_input_object_required"),
        "scheduler_input_too_large" => Some("scheduler_input_too_large"),
        "scheduler_task_unknown" => Some("scheduler_task_unknown"),
        "scheduler_task_disabled" => Some("scheduler_task_disabled"),
        "scheduler_idempotency_key_required" => Some("scheduler_idempotency_key_required"),
        "scheduler_idempotency_conflict" => Some("scheduler_idempotency_conflict"),
        "scheduler_task_insert_conflict" => Some("scheduler_task_insert_conflict"),
        _ => None,
    }
}

/// Enqueue every certificate that is due within the requested renewal window.
///
/// The read-only due query applies the eligibility filter and stable
/// `(not_after, id)` ordering. Each selected candidate is then passed to the
/// existing single-task enqueue API, which preserves the strict catalog
/// schema and idempotency key. There is no worker claim, executor, signer or
/// CA call in this function. Each item uses its own scheduler transaction.
///
/// If an item fails, the function returns a stable error immediately and does
/// not return a success report. Earlier item transactions remain committed;
/// rerunning the same window is safe because those items become idempotent.
pub async fn enqueue_due_certificate_renewal_tasks(
    pool: &PgPool,
    as_of: NaiveDateTime,
    renew_before: Duration,
    limit: i64,
    actor: &str,
) -> Result<CertificateRenewalTaskEnqueueReport, CertificateRenewalTaskBatchError> {
    let actor = normalize_batch_actor(actor)?;
    validate_batch_window(as_of, renew_before)?;
    validate_batch_limit(limit)?;

    let candidates = db::list_certificates_due_for_renewal(pool, as_of, renew_before, limit)
        .await
        .map_err(CertificateRenewalTaskBatchError::ListFailed)?;
    let mut report = CertificateRenewalTaskEnqueueReport {
        requested_limit: limit,
        selected: candidates.len(),
        created: 0,
        idempotent: 0,
        results: Vec::with_capacity(candidates.len()),
    };

    for candidate in candidates {
        let certificate_id = candidate.id.clone();
        let enqueued = enqueue_certificate_renewal_task(pool, &candidate, &actor)
            .await
            .map_err(|source| CertificateRenewalTaskBatchError::EnqueueFailed {
                code: stable_scheduler_error_code(&source)
                    .unwrap_or(PRIVATE_CA_RENEWAL_ENQUEUE_FAILED),
                certificate_id,
                source,
            })?;
        let disposition = if enqueued.idempotent {
            report.idempotent += 1;
            CertificateRenewalTaskEnqueueDisposition::Idempotent
        } else {
            report.created += 1;
            CertificateRenewalTaskEnqueueDisposition::Created
        };
        report.results.push(CertificateRenewalTaskEnqueueResult {
            candidate,
            task: enqueued.task,
            disposition,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_arguments_fail_closed_with_stable_codes() {
        assert_eq!(
            normalize_batch_actor(" \n\t ")
                .expect_err("empty actor must fail")
                .code(),
            PRIVATE_CA_RENEWAL_ACTOR_INVALID
        );
        assert_eq!(
            normalize_batch_actor(&"a".repeat(MAX_RENEWAL_ACTOR_LENGTH + 1))
                .expect_err("oversized actor must fail")
                .code(),
            PRIVATE_CA_RENEWAL_ACTOR_INVALID
        );
        assert_eq!(
            validate_batch_window(NaiveDateTime::MIN, Duration::seconds(-1))
                .expect_err("negative window must fail")
                .code(),
            "private_ca_renewal_window_invalid"
        );
        assert_eq!(
            validate_batch_limit(0)
                .expect_err("zero limit must fail")
                .code(),
            "private_ca_renewal_limit_invalid"
        );
        assert_eq!(
            validate_batch_limit(1001)
                .expect_err("oversized limit must fail")
                .code(),
            "private_ca_renewal_limit_invalid"
        );
    }

    #[test]
    fn dispositions_are_distinct_and_serializable() {
        assert_eq!(
            serde_json::to_string(&CertificateRenewalTaskEnqueueDisposition::Created)
                .expect("created disposition is serializable"),
            "\"created\""
        );
        assert_eq!(
            serde_json::to_string(&CertificateRenewalTaskEnqueueDisposition::Idempotent)
                .expect("idempotent disposition is serializable"),
            "\"idempotent\""
        );
    }
}
