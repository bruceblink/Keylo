use anyhow::{bail, Result};
use sqlx::PgPool;

use super::scheduler_backoff::set_scheduler_retry_available_at;
use super::scheduler_claim::{
    global_transaction, insert_worker_audit, lock_active_claim, validate_claim_identity,
    MAX_LEASE_SECONDS,
};
use crate::models::{SchedulerClaim, SchedulerTaskExecution};

/// Atomically select and claim the oldest queued task or a task whose lease
/// expired. The task status and claim row change in one transaction, so two
/// worker processes cannot both start the same attempt.
pub async fn claim_next_scheduler_task(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
) -> Result<Option<(SchedulerTaskExecution, SchedulerClaim)>> {
    claim_next_scheduler_task_filtered(pool, worker_id, lease_seconds, None, None).await
}

/// Atomically claim the oldest queued task for one exact task type.
///
/// Dedicated workers use this boundary so a task handler cannot accidentally
/// claim another subsystem's enabled task. Claim, lease and fencing semantics
/// remain identical to [`claim_next_scheduler_task`].
pub async fn claim_next_scheduler_task_of_type(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
    task_type: &str,
) -> Result<Option<(SchedulerTaskExecution, SchedulerClaim)>> {
    validate_task_type(task_type)?;
    claim_next_scheduler_task_filtered(pool, worker_id, lease_seconds, Some(task_type), None).await
}

/// Claim a renewal only when its source belongs to one of the configured
/// issuer/profile/subject bindings. Filtering precedes row locking and claim creation.
pub async fn claim_next_scheduler_renewal_task(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
    issuers: &[String],
    profiles: &[String],
    subjects: &[String],
) -> Result<Option<(SchedulerTaskExecution, SchedulerClaim)>> {
    if issuers.len() != profiles.len() || issuers.len() != subjects.len() || issuers.is_empty() {
        bail!("scheduler_renewal_scope_invalid");
    }
    claim_next_scheduler_task_filtered(
        pool,
        worker_id,
        lease_seconds,
        None,
        Some((issuers, profiles, subjects)),
    )
    .await
}

fn validate_task_type(task_type: &str) -> Result<()> {
    if task_type.trim().is_empty()
        || task_type.len() > 120
        || !task_type.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (index > 0 && matches!(byte, b'.' | b'_' | b'-'))
        })
    {
        bail!("scheduler_task_type_invalid");
    }
    Ok(())
}

async fn claim_next_scheduler_task_filtered(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
    task_type: Option<&str>,
    renewal_scopes: Option<(&[String], &[String], &[String])>,
) -> Result<Option<(SchedulerTaskExecution, SchedulerClaim)>> {
    if worker_id.trim().is_empty()
        || worker_id.len() > 255
        || worker_id.chars().any(char::is_control)
    {
        bail!("scheduler_worker_id_invalid");
    }
    if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
        bail!("scheduler_lease_seconds_invalid");
    }

    let mut transaction = global_transaction(pool).await?;
    let candidate = sqlx::query_as::<_, SchedulerTaskExecution>(
        "SELECT task.id, task.task_type, task.task_version, task.input,
                task.status, task.attempts, task.idempotency_key,
                catalog.retry_limit, catalog.timeout_seconds,
                catalog.cancellation_policy
         FROM scheduler_tasks task
         INNER JOIN scheduler_task_catalog catalog ON catalog.task_type = task.task_type
         LEFT JOIN scheduler_claims claim ON claim.task_id = task.id
         WHERE catalog.enabled = TRUE
           AND ($1::text IS NULL OR task.task_type = $1)
           AND (($2::text[] IS NULL AND task.task_type <> 'private-ca-certificate-renewal-recovery')
             OR ($2::text[] IS NOT NULL
               AND task.task_type IN ('private-ca-certificate-renewal', 'private-ca-certificate-renewal-recovery')
             AND EXISTS (
               SELECT 1 FROM unnest($2::text[], $3::text[], $4::text[]) AS scope(issuer, profile, subject)
               WHERE (task.task_type = 'private-ca-certificate-renewal' AND EXISTS (
                 SELECT 1 FROM issued_certificates AS cert
                 JOIN certificate_orders AS original ON original.id = cert.order_id
                 WHERE cert.id = task.input ->> 'certificate_id'
                   AND scope.issuer = original.issuer_provider_id AND scope.profile = cert.profile_id
                   AND scope.subject = cert.subject))
               OR (task.task_type = 'private-ca-certificate-renewal-recovery' AND EXISTS (
                 SELECT 1 FROM private_ca_renewal_signer_calls AS signing
                 WHERE signing.source_certificate_id = task.input -> 'renewal' ->> 'certificate_id'
                   AND signing.issuer_provider_id = scope.issuer AND signing.profile_id = scope.profile
                   AND task.input -> 'renewal' ->> 'subject' = scope.subject))
             )))
           AND (
             (task.status = 'queued' AND task.available_at <= clock_timestamp() AND
                (claim.task_id IS NULL OR claim.state IN ('succeeded', 'failed', 'cancelled')
                 OR claim.lease_expires_at <= clock_timestamp()))
             OR
             (task.status = 'running' AND
                (claim.task_id IS NULL OR claim.state IN ('succeeded', 'failed', 'cancelled')
                 OR claim.lease_expires_at <= clock_timestamp()))
           )
         ORDER BY task.created_at, task.id
         FOR UPDATE OF task SKIP LOCKED
         LIMIT 1",
    )
    .bind(task_type)
    .bind(renewal_scopes.map(|scope| scope.0))
    .bind(renewal_scopes.map(|scope| scope.1))
    .bind(renewal_scopes.map(|scope| scope.2))
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(candidate) = candidate else {
        transaction.commit().await?;
        return Ok(None);
    };

    let claim = sqlx::query_as::<_, SchedulerClaim>(
        "INSERT INTO scheduler_claims (
             task_id, worker_id, fencing_token, lease_expires_at, state, attempt
         ) VALUES ($1, $2, 1,
                   clock_timestamp() + ($3::double precision * INTERVAL '1 second'),
                   'claimed', 1)
         ON CONFLICT (task_id) DO UPDATE
         SET worker_id = EXCLUDED.worker_id,
             fencing_token = scheduler_claims.fencing_token + 1,
             lease_expires_at = EXCLUDED.lease_expires_at,
             state = 'claimed',
             attempt = scheduler_claims.attempt + 1,
             last_error = NULL,
             updated_at = NOW(),
             completed_at = NULL
         WHERE scheduler_claims.lease_expires_at <= clock_timestamp()
            OR scheduler_claims.state IN ('succeeded', 'failed', 'cancelled')
         RETURNING task_id, worker_id, fencing_token, lease_expires_at, state,
                   attempt, last_error, created_at, updated_at, completed_at",
    )
    .bind(&candidate.id)
    .bind(worker_id)
    .bind(lease_seconds)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(claim) = claim else {
        transaction.commit().await?;
        return Ok(None);
    };

    sqlx::query(
        "UPDATE scheduler_tasks
         SET status = 'running', attempts = GREATEST(attempts, $2),
             updated_at = NOW()
         WHERE id = $1",
    )
    .bind(&candidate.id)
    .bind(claim.attempt)
    .execute(&mut *transaction)
    .await?;
    insert_worker_audit(
        &mut transaction,
        "scheduler.task.claimed",
        worker_id,
        &candidate.id,
        &candidate.task_type,
        "running",
    )
    .await?;
    transaction.commit().await?;
    Ok(Some((
        SchedulerTaskExecution {
            attempts: claim.attempt,
            status: "running".to_owned(),
            ..candidate
        },
        claim,
    )))
}

/// Requeue a retryable attempt only when the caller still owns the active
/// fencing token. `max_attempts` is the catalog limit for the task type.
pub async fn requeue_scheduler_task(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
    max_attempts: i32,
    error_code: Option<&str>,
    error_message: Option<&str>,
) -> Result<bool> {
    validate_claim_identity(task_id, worker_id)?;
    if fencing_token < 1 || max_attempts < 1 {
        bail!("scheduler_retry_input_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let Some(claim) =
        lock_active_claim(&mut transaction, task_id, worker_id, fencing_token).await?
    else {
        transaction.commit().await?;
        return Ok(false);
    };
    if claim.attempt >= max_attempts {
        transaction.commit().await?;
        return Ok(false);
    }
    let task_type: String = sqlx::query_scalar(
        "SELECT task_type FROM scheduler_tasks
         WHERE id = $1 AND status = 'running' FOR UPDATE",
    )
    .bind(task_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("scheduler_task_not_running"))?;
    sqlx::query(
        "UPDATE scheduler_tasks
         SET status = 'queued', result = NULL, error_code = $2,
             error_message = $3, cancelled_at = NULL, updated_at = NOW()
         WHERE id = $1 AND status = 'running'",
    )
    .bind(task_id)
    .bind(error_code)
    .bind(error_message)
    .execute(&mut *transaction)
    .await?;
    set_scheduler_retry_available_at(&mut transaction, task_id, claim.attempt).await?;
    sqlx::query(
        "UPDATE scheduler_claims
         SET state = 'failed', last_error = $4, completed_at = clock_timestamp(),
             lease_expires_at = clock_timestamp(), updated_at = NOW()
         WHERE task_id = $1 AND worker_id = $2 AND fencing_token = $3",
    )
    .bind(task_id)
    .bind(worker_id)
    .bind(fencing_token)
    .bind(error_message)
    .execute(&mut *transaction)
    .await?;
    insert_worker_audit(
        &mut transaction,
        "scheduler.task.retry_scheduled",
        worker_id,
        task_id,
        &task_type,
        "queued",
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Record a side-effect key in PostgreSQL. The unique key makes this safe
/// across worker processes and after lease recovery.
pub async fn record_scheduler_effect_once(
    pool: &PgPool,
    task_id: &str,
    worker_id: &str,
    fencing_token: i64,
    effect_key: &str,
) -> Result<bool> {
    validate_claim_identity(task_id, worker_id)?;
    if fencing_token < 1 {
        bail!("scheduler_fencing_token_invalid");
    }
    if effect_key.trim().is_empty()
        || effect_key.len() > 255
        || effect_key.chars().any(char::is_control)
    {
        bail!("scheduler_effect_key_invalid");
    }
    let mut transaction = global_transaction(pool).await?;
    let Some(claim) =
        lock_active_claim(&mut transaction, task_id, worker_id, fencing_token).await?
    else {
        transaction.commit().await?;
        return Ok(false);
    };
    let task_type: String =
        sqlx::query_scalar("SELECT task_type FROM scheduler_tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&mut *transaction)
            .await?;
    let inserted = sqlx::query(
        "INSERT INTO scheduler_task_effects (task_id, effect_key)
         VALUES ($1, $2)
         ON CONFLICT (task_id, effect_key) DO NOTHING",
    )
    .bind(task_id)
    .bind(effect_key)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if inserted {
        insert_worker_audit(
            &mut transaction,
            "scheduler.effect.recorded",
            worker_id,
            task_id,
            &task_type,
            "recorded",
        )
        .await?;
    }
    transaction.commit().await?;
    let _ = claim;
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::validate_task_type;

    #[test]
    fn dedicated_task_type_validation_matches_catalog_format() {
        assert!(validate_task_type("private-ca-certificate-renewal").is_ok());
        assert!(validate_task_type("private_ca").is_ok());
        assert!(validate_task_type("").is_err());
        assert!(validate_task_type("Private-Ca").is_err());
        assert!(validate_task_type("private ca").is_err());
        assert!(validate_task_type(".private-ca").is_err());
    }
}
