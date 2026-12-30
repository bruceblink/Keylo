//! Platform-wide renewal alerts and immutable recovery bindings.
//!
//! Recovery reads historical metadata even when a source is no longer eligible.
//! Only the existing issuance transaction may decide whether it can be committed.

use anyhow::{ensure, Result};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    models::{
        CertificateRenewalCandidate, EnqueueSchedulerTaskRequest, EnqueueSchedulerTaskResult,
    },
    private_ca_renewal_scheduler::{
        build_certificate_renewal_task_input, CertificateRenewalTaskMetadata,
        PRIVATE_CA_RENEWAL_TASK_TYPE,
    },
};

use super::{
    private_ca::global_transaction, private_ca_renewal_signer_call::RenewalSignerCallIdentity,
};

pub const RECOVERY_TASK_TYPE: &str = "private-ca-certificate-renewal-recovery";

/// Public fields for the platform console. Task identities and errors stay private.
#[derive(Debug, Serialize, FromRow)]
pub struct PlatformRenewalAlert {
    pub certificate_id: String,
    pub subject: String,
    pub trust_domain: String,
    pub not_after: DateTime<Utc>,
    pub severity: String,
    pub renewal_status: Option<String>,
    pub recovery_status: Option<String>,
}

const PLATFORM_ALERT_FILTER: &str = " FROM issued_certificates c
    JOIN trust_domains d ON d.id = c.trust_domain_id
    WHERE c.tenant_id IS NULL AND c.organization_id IS NULL
      AND d.tenant_id IS NULL AND d.organization_id IS NULL
      AND c.status IN ('issued', 'expired') AND c.not_before <= $1 AND c.not_after <= $2
      AND ($3::text IS NULL OR CASE WHEN c.not_after <= $1 THEN 'expired' ELSE 'expiring' END = $3)
      AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.certificate_id = c.id)";

/// Count and read a platform page in the caller's authorization snapshot. The
/// task lookups run after pagination and select the newest matching records.
pub async fn platform_alert_page(
    tx: &mut Transaction<'_, Postgres>,
    days: u32,
    severity: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<PlatformRenewalAlert>, i64), sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let now = Utc::now().naive_utc();
    let cutoff = now + Duration::days(i64::from(days));
    let count = format!("SELECT count(*){PLATFORM_ALERT_FILTER}");
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(now)
        .bind(cutoff)
        .bind(severity)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "WITH page AS (SELECT c.id, c.subject, d.name, c.not_after{PLATFORM_ALERT_FILTER}
          ORDER BY c.not_after, c.id LIMIT $4 OFFSET $5)
         SELECT page.id AS certificate_id, page.subject, page.name AS trust_domain,
                page.not_after AT TIME ZONE 'UTC' AS not_after,
                CASE WHEN page.not_after <= $1 THEN 'expired' ELSE 'expiring' END AS severity,
                task.status AS renewal_status, recovery.status AS recovery_status
         FROM page
         LEFT JOIN LATERAL (
           SELECT id, status FROM scheduler_tasks
           WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = page.id
           ORDER BY created_at DESC, id DESC LIMIT 1
         ) task ON TRUE
         LEFT JOIN LATERAL (
           SELECT status FROM scheduler_tasks
           WHERE task_type = 'private-ca-certificate-renewal-recovery' AND input ->> 'original_task_id' = task.id
           ORDER BY created_at DESC, id DESC LIMIT 1
         ) recovery ON TRUE
         ORDER BY page.not_after, page.id"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(now)
        .bind(cutoff)
        .bind(severity)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut **tx)
        .await?;
    Ok((items, total))
}

/// Public operational metadata. No CSR, certificate bytes or signer payload.
#[derive(Debug, Serialize, FromRow)]
pub struct RenewalAlert {
    pub certificate_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: Option<String>,
    pub trust_domain_id: String,
    pub profile_id: String,
    pub subject: String,
    pub not_after: NaiveDateTime,
    pub severity: String,
    pub renewal_task_id: Option<String>,
    pub renewal_status: Option<String>,
    pub renewal_error_code: Option<String>,
    pub recovery_task_id: Option<String>,
    pub recovery_status: Option<String>,
    pub recovery_error_code: Option<String>,
}

/// Read expiring and expired certificates in stable cursor order.
pub async fn list_renewal_alerts(
    pool: &PgPool,
    now: NaiveDateTime,
    window_seconds: i64,
    limit: i64,
    after: Option<(NaiveDateTime, &str)>,
) -> Result<Vec<RenewalAlert>> {
    ensure!(
        (1..=31_536_000).contains(&window_seconds) && (1..=1001).contains(&limit),
        "private_ca_renewal_alert_query_invalid"
    );
    let cutoff = now
        .checked_add_signed(Duration::seconds(window_seconds))
        .ok_or_else(|| anyhow::anyhow!("private_ca_renewal_alert_query_invalid"))?;
    let mut tx = global_transaction(pool).await?;
    let rows = sqlx::query_as(
        "SELECT c.id AS certificate_id, c.tenant_id, c.organization_id, c.trust_domain_id,
                c.profile_id, c.subject, c.not_after,
                CASE WHEN c.not_after <= $1 THEN 'expired' ELSE 'expiring' END AS severity,
                task.id AS renewal_task_id, task.status AS renewal_status,
                task.error_code AS renewal_error_code, recovery.id AS recovery_task_id,
                recovery.status AS recovery_status, recovery.error_code AS recovery_error_code
         FROM issued_certificates c
         LEFT JOIN LATERAL (
           SELECT id, status, error_code FROM scheduler_tasks
           WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = c.id
           ORDER BY created_at DESC, id DESC LIMIT 1
         ) task ON TRUE
         LEFT JOIN LATERAL (
           SELECT id, status, error_code FROM scheduler_tasks
           WHERE task_type = 'private-ca-certificate-renewal-recovery' AND input ->> 'original_task_id' = task.id
           ORDER BY created_at DESC, id DESC LIMIT 1
         ) recovery ON TRUE
         WHERE c.status IN ('issued', 'expired') AND c.not_before <= $1 AND c.not_after <= $2
           AND ($3::timestamp IS NULL OR (c.not_after, c.id) > ($3, $4::text))
           AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.certificate_id = c.id)
         ORDER BY c.not_after, c.id LIMIT $5",
    )
    .bind(now)
    .bind(cutoff)
    .bind(after.map(|v| v.0))
    .bind(after.map(|v| v.1))
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows)
}

/// All fields are loaded from the original task and immutable signer claim.
pub struct RecoveryContext {
    pub input: Value,
    pub metadata: CertificateRenewalTaskMetadata,
    pub identity: RenewalSignerCallIdentity,
    pub trust_domain: String,
    pub profile_type: String,
}

/// Load a failed renewal with its original signing identity. No eligibility
/// decision or signing permission is implied by this read.
pub async fn recovery_context(pool: &PgPool, task_id: &str) -> Result<RecoveryContext> {
    let mut tx = global_transaction(pool).await?;
    let context = recovery_context_in_transaction(&mut tx, task_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_ca_renewal_recovery_unavailable"))?;
    tx.commit().await?;
    Ok(context)
}

/// Validate the original task and signer binding in the caller's snapshot.
/// Missing or mismatched records are ineligible. Database errors propagate.
pub(crate) async fn recovery_context_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    task_id: &str,
) -> Result<Option<RecoveryContext>, sqlx::Error> {
    let Some((input, key)): Option<(Value, String)> = sqlx::query_as(
        "SELECT input, idempotency_key FROM scheduler_tasks
         WHERE id = $1 AND task_type = $2 AND status = 'failed' AND idempotency_key IS NOT NULL",
    )
    .bind(task_id)
    .bind(PRIVATE_CA_RENEWAL_TASK_TYPE)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    let Ok(metadata) =
        crate::private_ca_renewal_scheduler::parse_certificate_renewal_task_input(&input)
    else {
        return Ok(None);
    };
    if key
        != format!(
            "private-ca-renewal:{}:{}",
            metadata.certificate_id, metadata.not_after
        )
    {
        return Ok(None);
    }
    let source: Option<CertificateRenewalCandidate> = sqlx::query_as(
        "SELECT id, tenant_id, organization_id, order_id, trust_domain_id, profile_id,
                serial_number, certificate_sha256, subject, not_before, not_after
         FROM issued_certificates WHERE id = $1",
    )
    .bind(&metadata.certificate_id)
    .fetch_optional(&mut **tx)
    .await?;
    if source
        .as_ref()
        .is_some_and(|source| build_certificate_renewal_task_input(source) != input)
    {
        return Ok(None);
    }
    let Some(identity): Option<RenewalSignerCallIdentity> = sqlx::query_as(
        "SELECT order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
                profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256
         FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1",
    )
    .bind(&metadata.certificate_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    if identity.tenant_id != metadata.tenant_id
        || identity.organization_id != metadata.organization_id
        || identity.trust_domain_id != metadata.trust_domain_id
        || identity.profile_id != metadata.profile_id
    {
        return Ok(None);
    }
    let Some((trust_domain, profile_type)): Option<(String, String)> = sqlx::query_as(
        "SELECT d.name, p.profile_type
         FROM certificate_orders original
         JOIN certificate_orders target ON target.id = $2
         JOIN issuer_providers issuer ON issuer.id = original.issuer_provider_id
         JOIN certificate_profiles p ON p.id = original.profile_id
         JOIN trust_domains d ON d.id = original.trust_domain_id
         WHERE original.id = $1 AND issuer.id = $3 AND issuer.trusted_root_sha256 = $4
           AND target.request_digest = $5 AND target.idempotency_key = $6
           AND target.status IN ('pending', 'issued')
           AND target.tenant_id IS NOT DISTINCT FROM original.tenant_id
           AND target.organization_id IS NOT DISTINCT FROM original.organization_id
           AND target.trust_domain_id = original.trust_domain_id AND target.profile_id = original.profile_id
           AND target.issuer_provider_id = issuer.id
           AND original.tenant_id IS NOT DISTINCT FROM $7::text
           AND original.organization_id IS NOT DISTINCT FROM $8::text
           AND original.trust_domain_id = $9 AND original.profile_id = $10",
    )
    .bind(&metadata.order_id).bind(&identity.order_id).bind(&identity.issuer_provider_id)
    .bind(&identity.trusted_root_sha256).bind(&identity.request_sha256)
    .bind(&key).bind(&identity.tenant_id).bind(&identity.organization_id)
    .bind(&identity.trust_domain_id).bind(&identity.profile_id)
    .fetch_optional(&mut **tx).await? else { return Ok(None) };
    Ok(Some(RecoveryContext {
        input,
        metadata,
        identity,
        trust_domain,
        profile_type,
    }))
}

/// Queue a query-only recovery with a caller-supplied idempotency identifier.
pub async fn enqueue_renewal_recovery(
    pool: &PgPool,
    task_id: &str,
    request_id: Uuid,
    actor: &str,
) -> Result<EnqueueSchedulerTaskResult> {
    let context = recovery_context(pool, task_id).await?;
    let request = EnqueueSchedulerTaskRequest {
        task_type: RECOVERY_TASK_TYPE.into(),
        input: json!({"original_task_id": task_id, "renewal": context.input}),
        idempotency_key: Some(format!(
            "private-ca-renewal-recovery:{task_id}:{request_id}"
        )),
    };
    crate::db::enqueue_scheduler_task(pool, &request, actor).await
}
