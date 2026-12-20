//! PostgreSQL persistence for K5 ABAC policy versions.
//!
//! Each lifecycle mutation locks a transaction-local advisory key derived from
//! the policy id. This serializes version allocation and publish/rollback state
//! transitions without holding a global table lock. Policy JSON is validated
//! before it is written and is decoded and validated again when it is read.

use crate::abac_policy::{Attributes, EvaluationBudget, EvaluationOutcome, Policy};
use anyhow::{Context, Result};
use sqlx::{PgPool, Row};

const POLICY_SCHEMA_VERSION: i16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedPolicyVersion {
    pub policy_id: String,
    pub version: u64,
    pub policy: Policy,
    pub state: String,
}

/// Create the next immutable draft version for one policy id.
pub async fn create_policy_draft(pool: &PgPool, policy: &Policy) -> Result<u64> {
    policy.validate().context("validate ABAC policy")?;
    let mut transaction = pool.begin().await?;
    lock_policy_catalog(&mut transaction, &policy.id).await?;
    let last_version = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT MAX(version) FROM abac_policy_versions WHERE policy_id = $1",
    )
    .bind(&policy.id)
    .fetch_one(&mut *transaction)
    .await?
    .unwrap_or(0);
    let version = u64::try_from(last_version)
        .ok()
        .and_then(|value| value.checked_add(1))
        .context("ABAC policy version overflow")?;
    let policy_json = serde_json::to_value(policy).context("serialize ABAC policy")?;
    sqlx::query(
        "INSERT INTO abac_policy_versions
            (policy_id, version, schema_version, policy, state)
         VALUES ($1, $2, $3, $4, 'draft')",
    )
    .bind(&policy.id)
    .bind(i64::try_from(version).context("ABAC policy version exceeds PostgreSQL bigint")?)
    .bind(POLICY_SCHEMA_VERSION)
    .bind(policy_json)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(version)
}

/// Publish a draft and move the previous published version to rolled_back.
pub async fn publish_policy_version(pool: &PgPool, policy_id: &str, version: u64) -> Result<()> {
    let mut transaction = pool.begin().await?;
    lock_policy_catalog(&mut transaction, policy_id).await?;
    let state = lock_policy_state(&mut transaction, policy_id, version).await?;
    if state != "draft" {
        anyhow::bail!("invalid_policy_transition:publish:{version}:{state}");
    }
    sqlx::query(
        "UPDATE abac_policy_versions
         SET state = 'rolled_back'
         WHERE policy_id = $1 AND state = 'published'",
    )
    .bind(policy_id)
    .execute(&mut *transaction)
    .await?;
    set_policy_state(&mut transaction, policy_id, version, "published").await?;
    transaction.commit().await?;
    Ok(())
}

/// Restore a rolled-back version and retire the current published version.
pub async fn rollback_policy_version(pool: &PgPool, policy_id: &str, version: u64) -> Result<()> {
    let mut transaction = pool.begin().await?;
    lock_policy_catalog(&mut transaction, policy_id).await?;
    let state = lock_policy_state(&mut transaction, policy_id, version).await?;
    if state != "rolled_back" {
        anyhow::bail!("invalid_policy_transition:rollback:{version}:{state}");
    }
    let published_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM abac_policy_versions
             WHERE policy_id = $1 AND state = 'published'
         )",
    )
    .bind(policy_id)
    .fetch_one(&mut *transaction)
    .await?;
    if !published_exists {
        anyhow::bail!("no_published_policy_version");
    }
    sqlx::query(
        "UPDATE abac_policy_versions
         SET state = 'rolled_back'
         WHERE policy_id = $1 AND state = 'published'",
    )
    .bind(policy_id)
    .execute(&mut *transaction)
    .await?;
    set_policy_state(&mut transaction, policy_id, version, "published").await?;
    transaction.commit().await?;
    Ok(())
}

/// Load one persisted version and validate its JSON policy representation.
pub async fn get_policy_version(
    pool: &PgPool,
    policy_id: &str,
    version: u64,
) -> Result<PersistedPolicyVersion> {
    let version =
        i64::try_from(version).context("ABAC policy version exceeds PostgreSQL bigint")?;
    let row = sqlx::query(
        "SELECT policy_id, version, schema_version, policy, state
         FROM abac_policy_versions
         WHERE policy_id = $1 AND version = $2",
    )
    .bind(policy_id)
    .bind(version)
    .fetch_optional(pool)
    .await?
    .with_context(|| format!("unknown_policy_version:{version}"))?;
    let schema_version: i16 = row.get("schema_version");
    if schema_version != POLICY_SCHEMA_VERSION {
        anyhow::bail!("unsupported_abac_policy_schema_version:{schema_version}");
    }
    let policy: Policy =
        serde_json::from_value(row.get("policy")).context("decode persisted ABAC policy")?;
    policy
        .validate()
        .context("validate persisted ABAC policy")?;
    Ok(PersistedPolicyVersion {
        policy_id: row.get("policy_id"),
        version: u64::try_from(row.get::<i64, _>("version"))?,
        policy,
        state: row.get("state"),
    })
}

/// Evaluate the currently published persisted version.
pub async fn evaluate_published_policy(
    pool: &PgPool,
    policy_id: &str,
    attributes: &Attributes,
    budget: EvaluationBudget,
) -> Result<(u64, EvaluationOutcome)> {
    let row = sqlx::query(
        "SELECT version, schema_version, policy
         FROM abac_policy_versions
         WHERE policy_id = $1 AND state = 'published'",
    )
    .bind(policy_id)
    .fetch_optional(pool)
    .await?
    .with_context(|| format!("no_published_policy_version:{policy_id}"))?;
    let schema_version: i16 = row.get("schema_version");
    if schema_version != POLICY_SCHEMA_VERSION {
        anyhow::bail!("unsupported_abac_policy_schema_version:{schema_version}");
    }
    let policy: Policy =
        serde_json::from_value(row.get("policy")).context("decode persisted ABAC policy")?;
    policy
        .validate()
        .context("validate persisted ABAC policy")?;
    let version = u64::try_from(row.get::<i64, _>("version"))?;
    Ok((version, policy.evaluate(attributes, budget)))
}

async fn lock_policy_catalog(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    policy_id: &str,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(policy_id)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

async fn lock_policy_state(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    policy_id: &str,
    version: u64,
) -> Result<String> {
    let version =
        i64::try_from(version).context("ABAC policy version exceeds PostgreSQL bigint")?;
    sqlx::query_scalar::<_, String>(
        "SELECT state FROM abac_policy_versions
         WHERE policy_id = $1 AND version = $2 FOR UPDATE",
    )
    .bind(policy_id)
    .bind(version)
    .fetch_optional(&mut **transaction)
    .await?
    .with_context(|| format!("unknown_policy_version:{version}"))
}

async fn set_policy_state(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    policy_id: &str,
    version: u64,
    state: &str,
) -> Result<()> {
    let version =
        i64::try_from(version).context("ABAC policy version exceeds PostgreSQL bigint")?;
    sqlx::query(
        "UPDATE abac_policy_versions SET state = $3
         WHERE policy_id = $1 AND version = $2",
    )
    .bind(policy_id)
    .bind(version)
    .bind(state)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
