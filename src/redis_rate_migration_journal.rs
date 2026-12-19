//! Redis rate 状态迁移的显式回滚 journal。
//!
//! 该模块只处理 `auth:rate` family。它复用只读扫描器和现有 key 映射，
//! 记录本批次真正新增的 PostgreSQL 行。apply 和 rollback 都不修改 Redis，
//! 也不会启用 AppState 的 PostgreSQL backend。

use crate::redis_state_migration::{
    build_redis_state_migration_plan_with_target, read_rate_candidates, MigrationPlanSummary,
    RateMigrationCandidate,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// 一次 rate 迁移的回滚凭据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateStateMigrationReceipt {
    pub batch_id: String,
    pub summary: MigrationPlanSummary,
}

type RateRow = (
    i64,
    DateTime<Utc>,
    Option<i16>,
    Option<i16>,
    Option<String>,
    Option<String>,
);

/// 执行 rate Redis→PostgreSQL apply，并记录可审计的新增行快照。
///
/// 预存 Matching 行不会写入 journal。只有本批次实际 INSERT 的行可以由
/// `rollback_rate_state_migration` 删除。Redis key、值和 TTL 始终保持不变。
pub async fn apply_rate_state_migration_with_journal(
    redis_url: &str,
    pool: &PgPool,
    key_prefix: &str,
    rate_window_seconds: i64,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<RateStateMigrationReceipt> {
    let current = build_redis_state_migration_plan_with_target(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
    )
    .await?;
    ensure_rate_plan_matches(&current, expected)?;
    let candidates = read_rate_candidates(redis_url, key_prefix, rate_window_seconds).await?;
    let expected_count = current
        .by_family
        .get("auth:rate")
        .map(|family| family.ready + family.already_present)
        .unwrap_or(0);
    if candidates.len() as u64 != expected_count {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }

    let batch_id = Uuid::new_v4().to_string();
    let applied_plan = rate_applied_plan(&current)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    insert_batch(
        &mut transaction,
        &batch_id,
        key_prefix,
        rate_window_seconds,
        expected,
        &applied_plan,
    )
    .await?;

    for candidate in &candidates {
        let row = read_rate_row(&mut transaction, candidate).await?;
        match row {
            None => {
                insert_rate_row(&mut transaction, key_prefix, candidate).await?;
                insert_item(&mut transaction, &batch_id, key_prefix, candidate).await?;
            }
            Some(row) => {
                if !rate_row_matches(row, candidate, key_prefix) {
                    return Err(anyhow::anyhow!("rate_migration_conflict"));
                }
            }
        }
    }

    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("rate migration commit failed"))?;
    Ok(RateStateMigrationReceipt {
        batch_id,
        summary: applied_plan,
    })
}

/// 回滚一个 rate journal 批次。
///
/// 只有 Redis 计划、候选值和 PostgreSQL 行快照都保持一致时才会删除；任何
/// 外部修改、TTL 变化、缺失 key 或目标行变化都会保守拒绝，并回滚当前事务。
pub async fn rollback_rate_state_migration(
    redis_url: &str,
    pool: &PgPool,
    batch_id: &str,
    key_prefix: &str,
    rate_window_seconds: i64,
) -> anyhow::Result<u64> {
    let batch: Option<(String, String, Value, Option<Value>)> = sqlx::query_as(
        "SELECT key_namespace, status, source_plan, applied_plan
         FROM public.security_rate_state_migration_batches
         WHERE batch_id = $1",
    )
    .bind(batch_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration journal read failed"))?;
    let Some((namespace, status, _source_plan, applied_plan)) = batch else {
        return Err(anyhow::anyhow!("rate_migration_batch_not_found"));
    };
    if namespace != key_prefix {
        return Err(anyhow::anyhow!("rate_migration_batch_mismatch"));
    }
    if status != "applied" {
        return Err(anyhow::anyhow!("rate_migration_batch_not_active"));
    }
    let Some(applied_plan) = applied_plan else {
        return Err(anyhow::anyhow!("rate_migration_plan_unavailable"));
    };
    let current_plan = build_redis_state_migration_plan_with_target(
        redis_url,
        pool,
        key_prefix,
        rate_window_seconds,
    )
    .await?;
    let current_plan_value = serde_json::to_value(&current_plan)
        .map_err(|_| anyhow::anyhow!("rate migration plan serialization failed"))?;
    if current_plan_value != applied_plan {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }

    let current_candidates =
        read_rate_candidates(redis_url, key_prefix, rate_window_seconds).await?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("postgres transaction unavailable"))?;
    let locked_batch: Option<(String, String)> = sqlx::query_as(
        "SELECT key_namespace, status
         FROM public.security_rate_state_migration_batches
         WHERE batch_id = $1
         FOR UPDATE",
    )
    .bind(batch_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration journal lock failed"))?;
    let Some((locked_namespace, locked_status)) = locked_batch else {
        return Err(anyhow::anyhow!("rate_migration_batch_not_found"));
    };
    if locked_namespace != key_prefix || locked_status != "applied" {
        return Err(anyhow::anyhow!("rate_migration_batch_not_active"));
    }

    let items: Vec<RateJournalItem> = sqlx::query_as(
        "SELECT scope, key_digest, bucket_start, \"count\", expires_at,
                key_version, key_family, key_namespace, key_logical_key
         FROM public.security_rate_state_migration_items
         WHERE batch_id = $1
         ORDER BY scope, key_digest, bucket_start
         FOR UPDATE",
    )
    .bind(batch_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration items read failed"))?;

    for item in &items {
        ensure_current_candidate(item, &current_candidates)?;
        let result = sqlx::query(
            "DELETE FROM public.security_rate_buckets
             WHERE scope = $1
               AND key_digest = $2
               AND bucket_start = $3
               AND \"count\" = $4
               AND expires_at = $5
               AND key_version = $6
               AND key_family = $7
               AND key_namespace = $8
               AND key_logical_key = $9",
        )
        .bind(&item.scope)
        .bind(&item.key_digest)
        .bind(item.bucket_start)
        .bind(item.count)
        .bind(item.expires_at)
        .bind(item.key_version)
        .bind(item.key_family)
        .bind(&item.key_namespace)
        .bind(&item.key_logical_key)
        .execute(&mut *transaction)
        .await
        .map_err(|_| anyhow::anyhow!("rate migration rollback delete failed"))?;
        if result.rows_affected() != 1 {
            return Err(anyhow::anyhow!("rate_migration_rollback_conflict"));
        }
    }
    sqlx::query(
        "UPDATE public.security_rate_state_migration_batches
         SET status = 'rolled_back', rolled_back_at = CURRENT_TIMESTAMP
         WHERE batch_id = $1 AND status = 'applied'",
    )
    .bind(batch_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration journal update failed"))?;
    transaction
        .commit()
        .await
        .map_err(|_| anyhow::anyhow!("rate migration rollback commit failed"))?;
    Ok(items.len() as u64)
}

#[derive(Debug, sqlx::FromRow)]
struct RateJournalItem {
    scope: String,
    key_digest: Vec<u8>,
    bucket_start: DateTime<Utc>,
    count: i64,
    expires_at: DateTime<Utc>,
    key_version: i16,
    key_family: i16,
    key_namespace: String,
    key_logical_key: String,
}

async fn insert_batch(
    transaction: &mut Transaction<'_, Postgres>,
    batch_id: &str,
    key_prefix: &str,
    rate_window_seconds: i64,
    source_plan: &MigrationPlanSummary,
    applied_plan: &MigrationPlanSummary,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO public.security_rate_state_migration_batches
             (batch_id, key_namespace, rate_window_seconds, source_plan, applied_plan, status)
         VALUES ($1, $2, $3, $4, $5, 'applied')",
    )
    .bind(batch_id)
    .bind(key_prefix)
    .bind(rate_window_seconds)
    .bind(serde_json::to_value(source_plan)?)
    .bind(serde_json::to_value(applied_plan)?)
    .execute(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration journal insert failed"))?;
    Ok(())
}

async fn read_rate_row(
    transaction: &mut Transaction<'_, Postgres>,
    candidate: &RateMigrationCandidate,
) -> anyhow::Result<Option<RateRow>> {
    sqlx::query_as(
        "SELECT \"count\", expires_at, key_version, key_family,
                key_namespace, key_logical_key
         FROM public.security_rate_buckets
         WHERE scope = $1 AND key_digest = $2 AND bucket_start = $3",
    )
    .bind(candidate.scope)
    .bind(candidate.digest.to_vec())
    .bind(candidate.bucket_start)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration target read failed"))
}

fn rate_row_matches(row: RateRow, candidate: &RateMigrationCandidate, key_prefix: &str) -> bool {
    let (count, _expires_at, version, family, namespace, logical) = row;
    count == candidate.count
        && version == Some(1)
        && family == Some(1)
        && namespace.as_deref() == Some(key_prefix)
        && logical.as_deref() == Some(candidate.logical_key.as_str())
}

async fn insert_rate_row(
    transaction: &mut Transaction<'_, Postgres>,
    key_prefix: &str,
    candidate: &RateMigrationCandidate,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, \"count\", expires_at,
              key_version, key_family, key_namespace, key_logical_key)
         VALUES ($1, $2, $3, $4, $5, 1, 1, $6, $7)",
    )
    .bind(candidate.scope)
    .bind(candidate.digest.to_vec())
    .bind(candidate.bucket_start)
    .bind(candidate.count)
    .bind(candidate.expires_at)
    .bind(key_prefix)
    .bind(&candidate.logical_key)
    .execute(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration insert failed"))?;
    Ok(())
}

async fn insert_item(
    transaction: &mut Transaction<'_, Postgres>,
    batch_id: &str,
    key_prefix: &str,
    candidate: &RateMigrationCandidate,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO public.security_rate_state_migration_items
             (batch_id, scope, key_digest, bucket_start, \"count\", expires_at,
              key_version, key_family, key_namespace, key_logical_key)
         VALUES ($1, $2, $3, $4, $5, $6, 1, 1, $7, $8)",
    )
    .bind(batch_id)
    .bind(candidate.scope)
    .bind(candidate.digest.to_vec())
    .bind(candidate.bucket_start)
    .bind(candidate.count)
    .bind(candidate.expires_at)
    .bind(key_prefix)
    .bind(&candidate.logical_key)
    .execute(&mut **transaction)
    .await
    .map_err(|_| anyhow::anyhow!("rate migration journal item insert failed"))?;
    Ok(())
}

fn ensure_rate_plan_matches(
    current: &MigrationPlanSummary,
    expected: &MigrationPlanSummary,
) -> anyhow::Result<()> {
    if current != expected {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    if current
        .by_family
        .get("auth:rate")
        .is_some_and(|family| family.conflicts > 0 || family.invalid > 0)
    {
        return Err(anyhow::anyhow!("rate_migration_conflict"));
    }
    Ok(())
}

fn rate_applied_plan(plan: &MigrationPlanSummary) -> anyhow::Result<MigrationPlanSummary> {
    let mut applied = plan.clone();
    let Some(family) = applied.by_family.get_mut("auth:rate") else {
        return Ok(applied);
    };
    let moved = family.ready;
    family.ready = 0;
    family.already_present += moved;
    applied.ready = applied
        .ready
        .checked_sub(moved)
        .ok_or_else(|| anyhow::anyhow!("rate migration plan count invalid"))?;
    applied.already_present += moved;
    Ok(applied)
}

fn ensure_current_candidate(
    item: &RateJournalItem,
    candidates: &[RateMigrationCandidate],
) -> anyhow::Result<()> {
    let candidate = candidates.iter().find(|candidate| {
        candidate.scope == item.scope
            && candidate.digest.as_slice() == item.key_digest.as_slice()
            && candidate.bucket_start == item.bucket_start
    });
    let Some(candidate) = candidate else {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    };
    if candidate.logical_key != item.key_logical_key
        || candidate.count != item.count
        || !datetime_close(candidate.expires_at, item.expires_at)
    {
        return Err(anyhow::anyhow!("migration_plan_changed"));
    }
    Ok(())
}

fn datetime_close(left: DateTime<Utc>, right: DateTime<Utc>) -> bool {
    (left.timestamp_millis() - right.timestamp_millis()).abs() <= 2_000
}
