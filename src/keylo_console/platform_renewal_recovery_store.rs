//! Check the current platform certificate and its original renewal binding.

use super::platform_certificate_store as certificates;
use crate::db::private_ca_renewal_operations::{recovery_context_in_transaction, RecoveryContext};
use chrono::NaiveDateTime;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(FromRow, Serialize)]
struct TaskVersion {
    id: String,
    status: String,
    updated_at: NaiveDateTime,
}

#[derive(FromRow, Serialize)]
struct RecoveryVersion {
    id: String,
    status: String,
    updated_at: NaiveDateTime,
    blocked: bool,
}

pub(super) struct EligibleRecovery {
    pub original_task_id: String,
    pub context: RecoveryContext,
    etag: String,
}

impl EligibleRecovery {
    pub fn etag(&self) -> &str {
        &self.etag
    }
}

pub(super) enum RecoveryState {
    NotFound,
    Ineligible,
    Eligible(Box<EligibleRecovery>),
}

/// Lock the certificate on writes. The same checks also serve the read snapshot.
pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    certificate_id: &str,
    lock: bool,
) -> Result<RecoveryState, sqlx::Error> {
    let Some(certificate) = certificates::get(tx, certificate_id, lock).await? else {
        return Ok(RecoveryState::NotFound);
    };
    if certificate.entry.status != "issued" {
        return Ok(RecoveryState::Ineligible);
    }
    let valid: bool = sqlx::query_scalar(
        "WITH observed_time AS (SELECT clock_timestamp() AT TIME ZONE 'UTC' AS value)
         SELECT c.status = 'issued' AND c.not_before <= observed_time.value
           AND c.not_after > observed_time.value
           AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.certificate_id = c.id)
         FROM issued_certificates c CROSS JOIN observed_time WHERE c.id = $1",
    )
    .bind(certificate_id)
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        return Ok(RecoveryState::Ineligible);
    }
    let Some(task): Option<TaskVersion> = sqlx::query_as(
        "SELECT id, status, updated_at FROM scheduler_tasks
         WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(certificate_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(RecoveryState::Ineligible);
    };
    if task.status != "failed" {
        return Ok(RecoveryState::Ineligible);
    }
    let Some(context) = recovery_context_in_transaction(tx, &task.id).await? else {
        return Ok(RecoveryState::Ineligible);
    };
    if context.metadata.tenant_id.is_some() || context.metadata.organization_id.is_some() {
        return Ok(RecoveryState::Ineligible);
    }
    let recovery: Option<RecoveryVersion> = sqlx::query_as(
        "SELECT id, status, updated_at,
                EXISTS (SELECT 1 FROM scheduler_tasks other
                  WHERE other.task_type = 'private-ca-certificate-renewal-recovery'
                    AND other.input ->> 'original_task_id' = $1
                    AND other.status IN ('queued', 'running', 'succeeded')) AS blocked
         FROM scheduler_tasks
         WHERE task_type = 'private-ca-certificate-renewal-recovery' AND input ->> 'original_task_id' = $1
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(&task.id)
    .fetch_optional(&mut **tx)
    .await?;
    if recovery.as_ref().is_some_and(|row| row.blocked) {
        return Ok(RecoveryState::Ineligible);
    }
    let bytes = serde_json::to_vec(&(
        "platform.certificate.renewal_recovery",
        certificate.etag(),
        &task,
        &context.metadata,
        &context.identity,
        recovery,
    ))
    .expect("renewal metadata serializes");
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(bytes)));
    Ok(RecoveryState::Eligible(Box::new(EligibleRecovery {
        original_task_id: task.id,
        context,
        etag,
    })))
}
