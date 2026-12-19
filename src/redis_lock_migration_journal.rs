//! Redis login-failure and lock-state migration journal。
//!
//! 该模块只处理 `auth:fail` 与 `auth:lock`。两个 Redis key 先合并为一个
//! PostgreSQL 状态行，再记录本批次真正新增的行。apply 和 rollback 都不修改
//! Redis，也不会启用 AppState 的 PostgreSQL backend。

use crate::redis_state_migration::{
    build_redis_state_migration_plan_with_target, read_lock_candidates, LockMigrationCandidate,
    MigrationPlanSummary,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// 一次 fail/lock 迁移的回滚凭据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockStateMigrationReceipt {
    pub batch_id: String,
    pub summary: MigrationPlanSummary,
}

type LockRow = (
    i64,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<i16>,
    Option<i16>,
    Option<String>,
    Option<String>,
);

/// 执行 fail/lock Redis→PostgreSQL apply，并记录可审计的新增行快照。
///
/// `auth:fail` 和 `auth:lock` 使用同一 digest。只有本批次实际 INSERT 的
/// 状态行进入 journal；预存 Matching 行不会被 rollback 删除。
pub async fn apply_lock_state_migration_with_journal(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<LockStateMigrationReceipt> {
    let current =
        build_redis_state_migration_plan_with_target(redis_url, pool, key_prefix, 60).await?;
    ensure_lock_plan_matches(&current, expected)?;
    let candidates = read_lock_candidates(redis_url, key_prefix).await?;
    ensure_candidate_key_count(&current, &candidates)?;

    let batch_id = Uuid::new_v4().to_string();
    let applied_plan = lock_applied_plan(&current)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    insert_batch(
        &mut transaction,
        &batch_id,
        key_prefix,
        expected,
        &applied_plan,
    )
    .await?;

    for candidate in &candidates {
        let row = read_lock_row(&mut transaction, candidate).await?;
        match row {
            None => {
                insert_lock_row(&mut transaction, key_prefix, candidate).await?;
                insert_item(&mut transaction, &batch_id, key_prefix, candidate).await?;
            }
            Some(row) => {
                if !lock_row_matches(&row, candidate, key_prefix) {
                    return Err(anyhow::anyhow!("lock_migration_conflict"));
                }
            }
        }
    }

    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("lock migration commit failed"))?;
    Ok(LockStateMigrationReceipt {
        batch_id,
        summary: applied_plan,
    })
}

/// Roll back one lock journal batch only when Redis and PostgreSQL still match.
///
/// The Redis values and their remaining TTLs are checked against the original
/// observation time. Any external change causes a conservative refusal.
pub async fn rollback_lock_state_migration(
    redis_url: &str,
    pool: &PgPool,
    batch_id: &str,
    key_prefix: &str,
) -> anyhow::Result<u64> {
    let batch: Option<(String, String, Value, Option<Value>)> = sqlx::query_as(
        "SELECT key_namespace, status, source_plan, applied_plan
         FROM public.security_lock_state_migration_batches
         WHERE batch_id = $1",
    )
    .bind(batch_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration journal read failed"))?;
    let Some((namespace, status, _source_plan, applied_plan)) = batch else {
        return Err(anyhow::anyhow!("lock_migration_batch_not_found"));
    };
    if namespace != key_prefix {
        return Err(anyhow::anyhow!("lock_migration_batch_mismatch"));
    }
    if status != "applied" {
        return Err(anyhow::anyhow!("lock_migration_batch_not_active"));
    }
    let Some(applied_plan) = applied_plan else {
        return Err(anyhow::anyhow!("lock_migration_plan_unavailable"));
    };
    let current_plan =
        build_redis_state_migration_plan_with_target(redis_url, pool, key_prefix, 60).await?;
    if serde_json::to_value(&current_plan)
        .map_err(|_| anyhow::anyhow!("lock migration plan serialization failed"))?
        != applied_plan
    {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    let current_candidates = read_lock_candidates(redis_url, key_prefix).await?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    let locked_batch: Option<(String, String)> = sqlx::query_as(
        "SELECT key_namespace, status
         FROM public.security_lock_state_migration_batches
         WHERE batch_id = $1
         FOR UPDATE",
    )
    .bind(batch_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration journal lock failed"))?;
    let Some((locked_namespace, locked_status)) = locked_batch else {
        return Err(anyhow::anyhow!("lock_migration_batch_not_found"));
    };
    if locked_namespace != key_prefix || locked_status != "applied" {
        return Err(anyhow::anyhow!("lock_migration_batch_not_active"));
    }

    let items: Vec<LockJournalItem> = sqlx::query_as(
        "SELECT key_digest, failed_count, failure_expires_at, locked_until,
                key_version, key_family, key_namespace, key_logical_key,
                observed_at_ms, failure_ttl_ms, lock_ttl_ms
         FROM public.security_lock_state_migration_items
         WHERE batch_id = $1
         ORDER BY key_digest
         FOR UPDATE",
    )
    .bind(batch_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration items read failed"))?;

    for item in &items {
        let candidate = current_candidates
            .iter()
            .find(|candidate| candidate.digest.as_slice() == item.key_digest.as_slice());
        let Some(candidate) = candidate else {
            return Err(anyhow::anyhow!("migration_plan_changed"));
        };
        ensure_candidate_matches(item, candidate)?;
        let result = sqlx::query(
            "DELETE FROM public.security_login_states
             WHERE key_digest = $1
               AND failed_count = $2
               AND failure_expires_at IS NOT DISTINCT FROM $3
               AND locked_until IS NOT DISTINCT FROM $4
               AND key_version = $5
               AND key_family = $6
               AND key_namespace = $7
               AND key_logical_key = $8",
        )
        .bind(&item.key_digest)
        .bind(item.failed_count)
        .bind(item.failure_expires_at)
        .bind(item.locked_until)
        .bind(item.key_version)
        .bind(item.key_family)
        .bind(&item.key_namespace)
        .bind(&item.key_logical_key)
        .execute(&mut *transaction)
        .await
        .map_err(|_| anyhow::anyhow!("lock migration rollback delete failed"))?;
        if result.rows_affected() != 1 {
            return Err(anyhow::anyhow!("lock_migration_rollback_conflict"));
        }
    }
    sqlx::query(
        "UPDATE public.security_lock_state_migration_batches
         SET status = 'rolled_back', rolled_back_at = CURRENT_TIMESTAMP
         WHERE batch_id = $1 AND status = 'applied'",
    )
    .bind(batch_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration journal update failed"))?;
    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("lock migration rollback commit failed"))?;
    Ok(items.len() as u64)
}

#[derive(Debug, sqlx::FromRow)]
struct LockJournalItem {
    key_digest: Vec<u8>,
    failed_count: i64,
    failure_expires_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
    key_version: i16,
    key_family: i16,
    key_namespace: String,
    key_logical_key: String,
    observed_at_ms: i64,
    failure_ttl_ms: Option<i64>,
    lock_ttl_ms: Option<i64>,
}

async fn insert_batch(
    transaction: &mut Transaction<'_, Postgres>,
    batch_id: &str,
    key_prefix: &str,
    source_plan: &MigrationPlanSummary,
    applied_plan: &MigrationPlanSummary,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO public.security_lock_state_migration_batches
             (batch_id, key_namespace, source_plan, applied_plan, status)
         VALUES ($1, $2, $3, $4, 'applied')",
    )
    .bind(batch_id)
    .bind(key_prefix)
    .bind(serde_json::to_value(source_plan)?)
    .bind(serde_json::to_value(applied_plan)?)
    .execute(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration journal insert failed"))?;
    Ok(())
}

async fn read_lock_row(
    transaction: &mut Transaction<'_, Postgres>,
    candidate: &LockMigrationCandidate,
) -> anyhow::Result<Option<LockRow>> {
    sqlx::query_as(
        "SELECT failed_count, failure_expires_at, locked_until,
                key_version, key_family, key_namespace, key_logical_key
         FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(candidate.digest.to_vec())
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration target read failed"))
}

fn lock_row_matches(row: &LockRow, candidate: &LockMigrationCandidate, key_prefix: &str) -> bool {
    let (count, failure, locked, version, family, namespace, logical) = row;
    *count == candidate.failed_count
        && datetime_close(*failure, candidate.failure_expires_at)
        && datetime_close(*locked, candidate.locked_until)
        && *version == Some(1)
        && *family == Some(2)
        && namespace.as_deref() == Some(key_prefix)
        && logical.as_deref() == Some(candidate.principal.as_str())
}

async fn insert_lock_row(
    transaction: &mut Transaction<'_, Postgres>,
    key_prefix: &str,
    candidate: &LockMigrationCandidate,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO public.security_login_states
             (key_digest, failed_count, failure_expires_at, locked_until,
              key_version, key_family, key_namespace, key_logical_key)
         VALUES ($1, $2, $3, $4, 1, 2, $5, $6)",
    )
    .bind(candidate.digest.to_vec())
    .bind(candidate.failed_count)
    .bind(candidate.failure_expires_at)
    .bind(candidate.locked_until)
    .bind(key_prefix)
    .bind(&candidate.principal)
    .execute(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration insert failed"))?;
    Ok(())
}

async fn insert_item(
    transaction: &mut Transaction<'_, Postgres>,
    batch_id: &str,
    key_prefix: &str,
    candidate: &LockMigrationCandidate,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO public.security_lock_state_migration_items
             (batch_id, key_digest, failed_count, failure_expires_at, locked_until,
              key_version, key_family, key_namespace, key_logical_key,
              observed_at_ms, failure_ttl_ms, lock_ttl_ms)
         VALUES ($1, $2, $3, $4, $5, 1, 2, $6, $7, $8, $9, $10)",
    )
    .bind(batch_id)
    .bind(candidate.digest.to_vec())
    .bind(candidate.failed_count)
    .bind(candidate.failure_expires_at)
    .bind(candidate.locked_until)
    .bind(key_prefix)
    .bind(&candidate.principal)
    .bind(candidate.observed_at_ms)
    .bind(candidate.failure_ttl_ms)
    .bind(candidate.lock_ttl_ms)
    .execute(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("lock migration journal item insert failed"))?;
    Ok(())
}

fn ensure_lock_plan_matches(
    current: &MigrationPlanSummary,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<()> {
    if current != expected {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    for family in ["auth:fail", "auth:lock"] {
        if current
            .by_family
            .get(family)
            .is_some_and(|summary| summary.conflicts > 0 || summary.invalid > 0)
        {
            return Err(anyhow::anyhow!("lock_migration_conflict"));
        }
    }
    Ok(())
}

fn ensure_candidate_key_count(
    plan: &MigrationPlanSummary,
    candidates: &[LockMigrationCandidate],
) -> anyhow::Result<()> {
    let plan_count = ["auth:fail", "auth:lock"]
        .into_iter()
        .filter_map(|family| plan.by_family.get(family))
        .map(|summary| summary.ready + summary.already_present)
        .sum::<u64>();
    let candidate_count = candidates
        .iter()
        .map(|candidate| u64::from(candidate.saw_failure) + u64::from(candidate.saw_lock))
        .sum::<u64>();
    if plan_count != candidate_count {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    Ok(())
}

fn lock_applied_plan(plan: &MigrationPlanSummary) -> anyhow::Result<MigrationPlanSummary> {
    let mut applied = plan.clone();
    let mut moved = 0_u64;
    for family in ["auth:fail", "auth:lock"] {
        if let Some(summary) = applied.by_family.get_mut(family) {
            moved = moved
                .checked_add(summary.ready)
                .ok_or_else(|| anyhow::anyhow!("lock migration plan count invalid"))?;
            summary.already_present = summary
                .already_present
                .checked_add(summary.ready)
                .ok_or_else(|| anyhow::anyhow!("lock migration plan count invalid"))?;
            summary.ready = 0;
        }
    }
    applied.ready = applied
        .ready
        .checked_sub(moved)
        .ok_or_else(|| anyhow::anyhow!("lock migration plan count invalid"))?;
    applied.already_present = applied
        .already_present
        .checked_add(moved)
        .ok_or_else(|| anyhow::anyhow!("lock migration plan count invalid"))?;
    Ok(applied)
}

fn ensure_candidate_matches(
    item: &LockJournalItem,
    candidate: &LockMigrationCandidate,
) -> anyhow::Result<()> {
    if candidate.digest.as_slice() != item.key_digest.as_slice()
        || candidate.failed_count != item.failed_count
        || !datetime_close(candidate.failure_expires_at, item.failure_expires_at)
        || !datetime_close(candidate.locked_until, item.locked_until)
        || candidate.saw_failure != item.failure_ttl_ms.is_some()
        || candidate.saw_lock != item.lock_ttl_ms.is_some()
        || candidate.principal != item.key_logical_key
        || !ttl_evolved_close(
            item.failure_ttl_ms,
            item.observed_at_ms,
            candidate.failure_ttl_ms,
            candidate.observed_at_ms,
        )
        || !ttl_evolved_close(
            item.lock_ttl_ms,
            item.observed_at_ms,
            candidate.lock_ttl_ms,
            candidate.observed_at_ms,
        )
    {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    Ok(())
}

fn ttl_evolved_close(
    initial_ttl_ms: Option<i64>,
    initial_observed_at_ms: i64,
    current_ttl_ms: Option<i64>,
    current_observed_at_ms: i64,
) -> bool {
    match (initial_ttl_ms, current_ttl_ms) {
        (None, None) => true,
        (Some(initial), Some(current)) => {
            let elapsed = current_observed_at_ms.saturating_sub(initial_observed_at_ms);
            let expected = initial.saturating_sub(elapsed);
            (current - expected).abs() <= 3_000
        }
        _ => false,
    }
}

fn datetime_close(left: Option<DateTime<Utc>>, right: Option<DateTime<Utc>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            (left.timestamp_millis() - right.timestamp_millis()).abs() <= 2_000
        }
        (None, None) => true,
        _ => false,
    }
}
