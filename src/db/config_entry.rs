use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

use crate::models::{
    ConfigEntry, ConfigEntryListQuery, CreateConfigEntryRequest, UpdateConfigEntryRequest,
};

const MAX_CACHE_ENTRIES: usize = 512;

#[derive(Debug, sqlx::FromRow)]
struct ConfigEntryRow {
    key: String,
    name: String,
    value: Option<String>,
    description: Option<String>,
    enabled: bool,
    mutable: bool,
    sensitive: bool,
    secret_ref: Option<String>,
    allowed_values: serde_json::Value,
    version: i64,
    created_by: Option<String>,
    updated_by: Option<String>,
    created_at: chrono::NaiveDateTime,
    updated_at: chrono::NaiveDateTime,
    deleted_at: Option<chrono::NaiveDateTime>,
}

impl ConfigEntryRow {
    /// Convert storage data into the only representation allowed outside the
    /// database transaction.  A malformed legacy row still has its sensitive
    /// value removed before it reaches the caller or cache.
    fn into_safe(mut self) -> ConfigEntry {
        if self.sensitive {
            self.value = None;
        }
        ConfigEntry {
            key: self.key,
            name: self.name,
            value: self.value,
            description: self.description,
            enabled: self.enabled,
            mutable: self.mutable,
            sensitive: self.sensitive,
            secret_ref: self.secret_ref,
            allowed_values: self.allowed_values,
            version: self.version,
            created_by: self.created_by,
            updated_by: self.updated_by,
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
        }
    }
}

#[derive(Default)]
struct ConfigEntryCache {
    entries: HashMap<String, ConfigEntry>,
}

static CONFIG_ENTRY_CACHE: OnceLock<Mutex<ConfigEntryCache>> = OnceLock::new();

fn config_entry_cache() -> &'static Mutex<ConfigEntryCache> {
    CONFIG_ENTRY_CACHE.get_or_init(|| Mutex::new(ConfigEntryCache::default()))
}

fn cache_entry(entry: &ConfigEntry) {
    let Ok(mut cache) = config_entry_cache().lock() else {
        return;
    };
    cache.entries.insert(entry.key.clone(), entry.clone());
    while cache.entries.len() > MAX_CACHE_ENTRIES {
        let Some(key) = cache.entries.keys().next().cloned() else {
            break;
        };
        cache.entries.remove(&key);
    }
}

/// Clear process-local configuration metadata after a write or explicit
/// refresh.  The database remains the source of truth.
pub fn refresh_config_entry_cache() {
    if let Ok(mut cache) = config_entry_cache().lock() {
        cache.entries.clear();
    }
}

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn required(field: &str, value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field}_required");
    }
    Ok(value.to_string())
}

fn optional_text(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn normalize_allowed_values(values: &[String]) -> Result<serde_json::Value> {
    let mut seen = HashSet::with_capacity(values.len());
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        let value = required("config_entry_allowed_value", value)?;
        if !seen.insert(value.clone()) {
            bail!("config_entry_allowed_values_duplicate");
        }
        normalized.push(value);
    }
    Ok(serde_json::json!(normalized))
}

fn parse_allowed_values(value: &serde_json::Value) -> Result<Vec<String>> {
    let Some(values) = value.as_array() else {
        bail!("config_entry_allowed_values_invalid");
    };
    values
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .filter(|item| !item.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("config_entry_allowed_values_invalid"))
        })
        .collect()
}

fn validate_value_source(
    sensitive: bool,
    value: Option<&str>,
    secret_ref: Option<&str>,
    allowed_values_json: &serde_json::Value,
) -> Result<()> {
    let values = parse_allowed_values(allowed_values_json)?;
    if sensitive {
        if value.is_some() {
            bail!("config_entry_sensitive_value_forbidden");
        }
        if secret_ref.is_none_or(|value| value.trim().is_empty()) {
            bail!("config_entry_secret_ref_required");
        }
        if !values.is_empty() {
            bail!("config_entry_sensitive_allowed_values_invalid");
        }
        return Ok(());
    }

    if secret_ref.is_some() {
        bail!("config_entry_secret_ref_forbidden");
    }
    let value = value.ok_or_else(|| anyhow::anyhow!("config_entry_value_required"))?;
    let value = value.trim();
    if value.is_empty() {
        bail!("config_entry_value_required");
    }
    if !values.is_empty() && !values.iter().any(|candidate| candidate == value) {
        bail!("config_entry_value_not_allowed");
    }
    Ok(())
}

fn actor_value(actor: Option<&str>) -> Option<String> {
    actor
        .map(str::trim)
        .filter(|actor| !actor.is_empty())
        .map(str::to_owned)
}

async fn insert_config_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: Option<&str>,
    entry: &ConfigEntryRow,
) -> Result<()> {
    // Do not include value or secret_ref.  This detail is intentionally safe
    // for audit exports and log consumers even when the entry is sensitive.
    let detail = format!(
        "key={};sensitive={};version={}",
        entry.key, entry.sensitive, entry.version
    );
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(event_type)
    .bind(actor)
    .bind(detail)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

const SELECT_CONFIG_ENTRY: &str = "SELECT key, name, value, description, enabled, mutable,
       sensitive, secret_ref, allowed_values, version, created_by, updated_by,
       created_at, updated_at, deleted_at
FROM config_entries";

fn list_limit_offset(limit: i64, offset: i64) -> (i64, i64) {
    (limit.clamp(1, 200), offset.max(0))
}

pub async fn list_config_entries_for_platform(
    pool: &PgPool,
    query: &ConfigEntryListQuery,
    limit: i64,
    offset: i64,
) -> Result<(Vec<ConfigEntry>, bool)> {
    let (limit, offset) = list_limit_offset(limit, offset);
    let mut transaction = global_transaction(pool).await?;
    let sql = format!(
        "{SELECT_CONFIG_ENTRY}
         WHERE ($1::TEXT IS NULL OR key ILIKE '%' || $1 || '%')
           AND ($2::TEXT IS NULL OR name ILIKE '%' || $2 || '%')
           AND ($3::BOOLEAN IS NULL OR enabled = $3)
           AND ($4::BOOLEAN IS NULL OR sensitive = $4)
           AND ($5::BOOLEAN OR deleted_at IS NULL)
         ORDER BY key
         LIMIT $6 OFFSET $7"
    );
    let mut rows = sqlx::query_as::<_, ConfigEntryRow>(sqlx::AssertSqlSafe(sql))
        .bind(query.key.as_deref())
        .bind(query.name.as_deref())
        .bind(query.enabled)
        .bind(query.sensitive)
        .bind(query.include_deleted.unwrap_or(false))
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&mut *transaction)
        .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;

    let entries = rows
        .into_iter()
        .map(ConfigEntryRow::into_safe)
        .collect::<Vec<_>>();
    for entry in &entries {
        cache_entry(entry);
    }
    Ok((entries, has_more))
}

pub async fn get_config_entry_for_platform(
    pool: &PgPool,
    key: &str,
) -> Result<Option<ConfigEntry>> {
    let key = required("config_entry_key", key)?;
    let mut transaction = global_transaction(pool).await?;
    let sql = format!("{SELECT_CONFIG_ENTRY} WHERE key = $1 AND deleted_at IS NULL");
    let row = sqlx::query_as::<_, ConfigEntryRow>(sqlx::AssertSqlSafe(sql))
        .bind(key)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    let entry = row.map(ConfigEntryRow::into_safe);
    if let Some(entry) = &entry {
        cache_entry(entry);
    }
    Ok(entry)
}

pub async fn create_config_entry_for_platform(
    pool: &PgPool,
    request: &CreateConfigEntryRequest,
) -> Result<ConfigEntry> {
    create_config_entry_for_platform_with_actor(pool, request, None).await
}

pub async fn create_config_entry_for_platform_with_actor(
    pool: &PgPool,
    request: &CreateConfigEntryRequest,
    actor: Option<&str>,
) -> Result<ConfigEntry> {
    let key = required("config_entry_key", &request.key)?;
    let name = required("config_entry_name", &request.name)?;
    let sensitive = request.sensitive.unwrap_or(false);
    let allowed_values =
        normalize_allowed_values(request.allowed_values.as_deref().unwrap_or(&[]))?;
    let value = request.value.as_deref().map(str::trim).map(str::to_owned);
    let secret_ref = request
        .secret_ref
        .as_deref()
        .map(str::trim)
        .map(str::to_owned);
    validate_value_source(
        sensitive,
        value.as_deref(),
        secret_ref.as_deref(),
        &allowed_values,
    )?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, ConfigEntryRow>(
        "INSERT INTO config_entries
            (key, name, value, description, enabled, mutable, sensitive, secret_ref,
             allowed_values, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
         RETURNING key, name, value, description, enabled, mutable, sensitive, secret_ref,
                   allowed_values, version, created_by, updated_by, created_at,
                   updated_at, deleted_at",
    )
    .bind(key)
    .bind(name)
    .bind(if sensitive { None } else { value })
    .bind(optional_text(request.description.as_deref()))
    .bind(request.enabled.unwrap_or(true))
    .bind(request.mutable.unwrap_or(true))
    .bind(sensitive)
    .bind(if sensitive { secret_ref } else { None })
    .bind(allowed_values)
    .bind(actor.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    insert_config_audit(
        &mut transaction,
        "config.entry.created",
        actor.as_deref(),
        &row,
    )
    .await?;
    let entry = row.into_safe();
    transaction.commit().await?;
    cache_entry(&entry);
    Ok(entry)
}

pub async fn update_config_entry_for_platform(
    pool: &PgPool,
    key: &str,
    request: &UpdateConfigEntryRequest,
) -> Result<Option<ConfigEntry>> {
    update_config_entry_for_platform_with_actor(pool, key, request, None).await
}

pub async fn update_config_entry_for_platform_with_actor(
    pool: &PgPool,
    key: &str,
    request: &UpdateConfigEntryRequest,
    actor: Option<&str>,
) -> Result<Option<ConfigEntry>> {
    let key = required("config_entry_key", key)?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let sql = format!("{SELECT_CONFIG_ENTRY} WHERE key = $1 AND deleted_at IS NULL FOR UPDATE");
    let current = sqlx::query_as::<_, ConfigEntryRow>(sqlx::AssertSqlSafe(sql))
        .bind(&key)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if let Some(expected_version) = request.expected_version {
        if expected_version != current.version {
            bail!("config_entry_version_conflict");
        }
    }
    if !current.mutable
        && (request.name.is_some()
            || request.value.is_some()
            || request.description.is_some()
            || request.enabled.is_some()
            || request.mutable.is_some()
            || request.sensitive.is_some()
            || request.secret_ref.is_some()
            || request.allowed_values.is_some())
    {
        bail!("config_entry_immutable");
    }

    let name = request
        .name
        .as_deref()
        .map(|value| required("config_entry_name", value))
        .transpose()?
        .unwrap_or(current.name.clone());
    let sensitive = request.sensitive.unwrap_or(current.sensitive);
    if !sensitive && request.secret_ref.is_some() {
        bail!("config_entry_secret_ref_forbidden");
    }
    let value = if sensitive {
        None
    } else {
        request
            .value
            .as_deref()
            .map(str::trim)
            .map(str::to_owned)
            .or(current.value.clone())
    };
    let secret_ref = if sensitive {
        request
            .secret_ref
            .as_deref()
            .map(str::trim)
            .map(str::to_owned)
            .or(current.secret_ref.clone())
    } else {
        None
    };
    let allowed_values = match request.allowed_values.as_deref() {
        Some(values) => normalize_allowed_values(values)?,
        None => current.allowed_values.clone(),
    };
    validate_value_source(
        sensitive,
        value.as_deref(),
        secret_ref.as_deref(),
        &allowed_values,
    )?;
    let description = request
        .description
        .as_ref()
        .map(|value| optional_text(value.as_deref()))
        .unwrap_or(current.description.clone());
    let row = sqlx::query_as::<_, ConfigEntryRow>(
        "UPDATE config_entries
         SET name = $2, value = $3, description = $4, enabled = $5, mutable = $6,
             sensitive = $7, secret_ref = $8, allowed_values = $9,
             version = version + 1, updated_by = $10, updated_at = NOW()
         WHERE key = $1
         RETURNING key, name, value, description, enabled, mutable, sensitive, secret_ref,
                   allowed_values, version, created_by, updated_by, created_at,
                   updated_at, deleted_at",
    )
    .bind(&key)
    .bind(name)
    .bind(value)
    .bind(description)
    .bind(request.enabled.unwrap_or(current.enabled))
    .bind(request.mutable.unwrap_or(current.mutable))
    .bind(sensitive)
    .bind(secret_ref)
    .bind(allowed_values)
    .bind(actor.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    insert_config_audit(
        &mut transaction,
        "config.entry.updated",
        actor.as_deref(),
        &row,
    )
    .await?;
    let entry = row.into_safe();
    transaction.commit().await?;
    cache_entry(&entry);
    Ok(Some(entry))
}

pub async fn deactivate_config_entry_for_platform(
    pool: &PgPool,
    key: &str,
) -> Result<Option<ConfigEntry>> {
    deactivate_config_entry_for_platform_with_actor(pool, key, None).await
}

pub async fn deactivate_config_entry_for_platform_with_actor(
    pool: &PgPool,
    key: &str,
    actor: Option<&str>,
) -> Result<Option<ConfigEntry>> {
    let key = required("config_entry_key", key)?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, ConfigEntryRow>(
        "UPDATE config_entries
         SET enabled = FALSE, version = version + 1, updated_by = $2, updated_at = NOW()
         WHERE key = $1 AND deleted_at IS NULL
         RETURNING key, name, value, description, enabled, mutable, sensitive, secret_ref,
                   allowed_values, version, created_by, updated_by, created_at,
                   updated_at, deleted_at",
    )
    .bind(key)
    .bind(actor.as_deref())
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(row) = row else {
        transaction.commit().await?;
        return Ok(None);
    };
    insert_config_audit(
        &mut transaction,
        "config.entry.deactivated",
        actor.as_deref(),
        &row,
    )
    .await?;
    let entry = row.into_safe();
    transaction.commit().await?;
    cache_entry(&entry);
    Ok(Some(entry))
}

pub async fn delete_config_entry_for_platform(
    pool: &PgPool,
    key: &str,
) -> Result<Option<ConfigEntry>> {
    delete_config_entry_for_platform_with_actor(pool, key, None).await
}

pub async fn delete_config_entry_for_platform_with_actor(
    pool: &PgPool,
    key: &str,
    actor: Option<&str>,
) -> Result<Option<ConfigEntry>> {
    let key = required("config_entry_key", key)?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, ConfigEntryRow>(
        "UPDATE config_entries
         SET enabled = FALSE, deleted_at = NOW(), version = version + 1,
             updated_by = $2, updated_at = NOW()
         WHERE key = $1 AND deleted_at IS NULL
         RETURNING key, name, value, description, enabled, mutable, sensitive, secret_ref,
                   allowed_values, version, created_by, updated_by, created_at,
                   updated_at, deleted_at",
    )
    .bind(key)
    .bind(actor.as_deref())
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(row) = row else {
        transaction.commit().await?;
        return Ok(None);
    };
    insert_config_audit(
        &mut transaction,
        "config.entry.deleted",
        actor.as_deref(),
        &row,
    )
    .await?;
    let entry = row.into_safe();
    transaction.commit().await?;
    cache_entry(&entry);
    Ok(Some(entry))
}

/// Refresh the process-local cache and audit the operation in the same Global
/// transaction used for the platform operation.
pub async fn refresh_config_entry_cache_for_platform(
    pool: &PgPool,
    actor: Option<&str>,
) -> Result<()> {
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let detail = "scope=global";
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind("config.cache.refreshed")
    .bind(actor.as_deref())
    .bind(detail)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    refresh_config_entry_cache();
    Ok(())
}
