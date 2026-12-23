//! Build and enqueue metadata-only private CA certificate renewal tasks.
//!
//! This boundary accepts only the read-only `CertificateRenewalCandidate`
//! returned by the renewal query. It never accepts certificate bytes, a CSR,
//! private key material, or signer credentials.

use chrono::NaiveDateTime;
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;

use crate::{
    db,
    models::{
        CertificateRenewalCandidate, EnqueueSchedulerTaskRequest, EnqueueSchedulerTaskResult,
    },
};

/// Catalog identifier reserved for certificate renewal work.
pub const PRIVATE_CA_RENEWAL_TASK_TYPE: &str = "private-ca-certificate-renewal";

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
