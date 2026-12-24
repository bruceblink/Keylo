//! Recheck and lock the renewal source within the issuance transaction.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::{Postgres, Transaction};

use crate::{
    models::{CertificateOrder, CertificateRenewalCandidate},
    private_ca_renewal_scheduler::certificate_renewal_idempotency_key,
};

pub(super) async fn lock_source(
    tx: &mut Transaction<'_, Postgres>,
    source_id: &str,
    at: NaiveDateTime,
) -> Result<CertificateRenewalCandidate> {
    let source = sqlx::query_as::<_, CertificateRenewalCandidate>(
        "SELECT c.id, c.tenant_id, c.organization_id, c.order_id, c.trust_domain_id,
                c.profile_id, c.serial_number, c.certificate_sha256, c.subject, c.not_before, c.not_after
         FROM issued_certificates c JOIN certificate_orders o ON o.id = c.order_id
         WHERE c.id = $1 AND c.status = 'issued' AND o.status = 'issued'
           AND c.not_before <= $2 AND c.not_after > $2
           AND o.trust_domain_id = c.trust_domain_id AND o.profile_id = c.profile_id
           AND o.tenant_id IS NOT DISTINCT FROM c.tenant_id
           AND o.organization_id IS NOT DISTINCT FROM c.organization_id
         FOR UPDATE OF c, o",
    )
    .bind(source_id)
    .bind(at)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_ca_renewal_source_certificate_not_eligible"))?;
    // A revocation can commit while the row-lock statement waits. Check again
    // in a new statement after the certificate lock has been acquired.
    let still_valid: bool = sqlx::query_scalar(
        "WITH observed_time AS (SELECT clock_timestamp() AT TIME ZONE 'UTC' AS value)
         SELECT c.status = 'issued' AND c.not_before <= observed_time.value
           AND c.not_after > observed_time.value
           AND NOT EXISTS(SELECT 1 FROM certificate_revocations WHERE certificate_id = c.id)
         FROM issued_certificates c CROSS JOIN observed_time WHERE c.id = $1",
    )
    .bind(source_id)
    .fetch_one(&mut **tx)
    .await?;
    ensure!(
        still_valid,
        "private_ca_renewal_source_certificate_not_eligible"
    );
    Ok(source)
}

pub(super) async fn validate_target(
    tx: &mut Transaction<'_, Postgres>,
    source: &CertificateRenewalCandidate,
    target: &CertificateOrder,
    subject: &str,
) -> Result<()> {
    let parent: (String, Option<String>) = sqlx::query_as(
        "SELECT enrollment_id, issuer_provider_id FROM certificate_orders WHERE id = $1",
    )
    .bind(&source.order_id)
    .fetch_one(&mut **tx)
    .await?;
    ensure!(
        target.id != source.order_id
            && target.tenant_id == source.tenant_id
            && target.organization_id == source.organization_id
            && target.trust_domain_id == source.trust_domain_id
            && target.profile_id == source.profile_id
            && target.enrollment_id == parent.0
            && target.issuer_provider_id == parent.1
            && subject == source.subject
            && target.idempotency_key == certificate_renewal_idempotency_key(source),
        "private_ca_renewal_source_binding_mismatch"
    );
    Ok(())
}
