//! Claim jobs in short transactions and fence every result by attempt and deadline.

use crate::db;
use anyhow::Result;
use sqlx::{PgPool, Postgres, Transaction};

#[derive(sqlx::FromRow)]
pub(super) struct JobClaim {
    pub id: String,
    pub tenant: String,
    pub organization: String,
    pub actor: String,
    pub principal: String,
    pub code: String,
    pub version: i64,
    pub attempt: i32,
}

pub(super) enum Claim {
    Work(JobClaim),
    Exhausted,
}

/// Global access to export jobs exists only in this transaction-local worker scope.
pub(super) async fn worker_scope(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    db::set_global_scope(tx).await?;
    sqlx::query(
        "SELECT set_config('keylo.console_export_worker', 'on', true),
        set_config('keylo.console_organization_id', '', true)",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn claim(pool: &PgPool) -> Result<Option<Claim>> {
    let mut tx = pool.begin().await?;
    worker_scope(&mut tx).await?;
    let row: Option<JobClaim> = sqlx::query_as(
        "SELECT id, tenant_id AS tenant, organization_id AS organization,
                actor_id AS actor, principal_id AS principal, dictionary_code AS code,
                source_version AS version, attempt_count AS attempt
         FROM console_export_jobs
         WHERE status = 'queued' OR (status = 'running' AND processing_until <= clock_timestamp())
         ORDER BY created_at, id FOR UPDATE SKIP LOCKED LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(mut claim) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    if claim.attempt == 3 {
        sqlx::query(
            "UPDATE console_export_jobs SET status = 'failed', error_code = 'attempts_exhausted',
             processing_until = NULL, updated_at = clock_timestamp() WHERE id = $1",
        )
        .bind(&claim.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Some(Claim::Exhausted));
    }
    sqlx::query(
        "UPDATE console_export_jobs SET status = 'running', attempt_count = attempt_count + 1,
         processing_until = clock_timestamp() + interval '30 seconds', updated_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(&claim.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    claim.attempt += 1;
    Ok(Some(Claim::Work(claim)))
}

/// A worker whose deadline expired or whose claim was replaced cannot publish.
pub(super) async fn finish(
    tx: &mut Transaction<'_, Postgres>,
    claim: &JobClaim,
    content: Option<&[u8]>,
    error: Option<&str>,
) -> Result<bool> {
    let status = if error.is_some() {
        "failed"
    } else {
        "succeeded"
    };
    let changed = sqlx::query(
        "UPDATE console_export_jobs SET status = $3, content = $4, error_code = $5,
         processing_until = NULL, updated_at = clock_timestamp()
         WHERE id = $1 AND attempt_count = $2 AND status = 'running'
           AND processing_until > clock_timestamp()",
    )
    .bind(&claim.id)
    .bind(claim.attempt)
    .bind(status)
    .bind(content)
    .bind(error)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(changed == 1)
}
