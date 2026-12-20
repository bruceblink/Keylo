use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

use crate::models::{
    is_valid_dictionary_status, CreateDictionaryDataRequest, CreateDictionaryTypeRequest,
    DictionaryData, DictionaryDataListQuery, DictionaryType, DictionaryTypeListQuery,
    UpdateDictionaryDataRequest, UpdateDictionaryTypeRequest, DICTIONARY_STATUS_ACTIVE,
    DICTIONARY_STATUS_DELETED, DICTIONARY_STATUS_DISABLED,
};

const MAX_CACHED_TYPES: usize = 128;
const MAX_CACHED_DATA: usize = 1_024;

#[derive(Default)]
struct DictionaryCache {
    types: HashMap<String, DictionaryType>,
    type_order: VecDeque<String>,
    data: HashMap<String, DictionaryData>,
    data_order: VecDeque<String>,
}

static DICTIONARY_CACHE: OnceLock<Mutex<DictionaryCache>> = OnceLock::new();

fn dictionary_cache() -> &'static Mutex<DictionaryCache> {
    DICTIONARY_CACHE.get_or_init(|| Mutex::new(DictionaryCache::default()))
}

fn cache_type(dictionary_type: &DictionaryType) {
    let Ok(mut cache) = dictionary_cache().lock() else {
        return;
    };
    if !cache.types.contains_key(&dictionary_type.id) {
        cache.type_order.push_back(dictionary_type.id.clone());
    }
    cache
        .types
        .insert(dictionary_type.id.clone(), dictionary_type.clone());
    while cache.types.len() > MAX_CACHED_TYPES {
        if let Some(id) = cache.type_order.pop_front() {
            cache.types.remove(&id);
        }
    }
}

fn cache_data(data: &DictionaryData) {
    let Ok(mut cache) = dictionary_cache().lock() else {
        return;
    };
    if !cache.data.contains_key(&data.id) {
        cache.data_order.push_back(data.id.clone());
    }
    cache.data.insert(data.id.clone(), data.clone());
    while cache.data.len() > MAX_CACHED_DATA {
        if let Some(id) = cache.data_order.pop_front() {
            cache.data.remove(&id);
        }
    }
}

/// Clear process-local dictionary metadata after writes or an explicit refresh.
/// The database and route authorization remain the source of truth.
pub fn refresh_dictionary_cache() {
    if let Ok(mut cache) = dictionary_cache().lock() {
        cache.types.clear();
        cache.type_order.clear();
        cache.data.clear();
        cache.data_order.clear();
    }
}

fn invalidate_after_write() {
    refresh_dictionary_cache();
}

fn required(field: &str, value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field}_required");
    }
    Ok(value.to_string())
}

fn optional_remark(value: Option<&str>) -> Option<String> {
    value.map(|value| value.trim().to_string())
}

fn status(field: &str, value: &str, allow_deleted: bool) -> Result<String> {
    let value = required(field, value)?;
    if !is_valid_dictionary_status(&value) || (!allow_deleted && value == DICTIONARY_STATUS_DELETED)
    {
        bail!("{field}_invalid");
    }
    Ok(value)
}

fn sort_order(value: i32) -> Result<i32> {
    if value < 0 {
        bail!("dictionary_sort_order_invalid");
    }
    Ok(value)
}

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn list_limit_offset(limit: i64, offset: i64) -> (i64, i64) {
    (limit.clamp(1, 200), offset.max(0))
}

pub async fn list_dictionary_types_for_platform(
    pool: &PgPool,
    query: &DictionaryTypeListQuery,
    limit: i64,
    offset: i64,
) -> Result<(Vec<DictionaryType>, bool)> {
    let (limit, offset) = list_limit_offset(limit, offset);
    let mut transaction = global_transaction(pool).await?;
    let mut rows = sqlx::query_as::<_, DictionaryType>(
        "SELECT id, code, name, label, status, enabled, remark, deleted, version,
                created_at, updated_at
         FROM dictionary_types
         WHERE ($1::TEXT IS NULL OR code ILIKE '%' || $1 || '%')
           AND ($2::TEXT IS NULL OR name ILIKE '%' || $2 || '%')
           AND ($3::TEXT IS NULL OR status = $3)
           AND ($4::BOOLEAN IS NULL OR enabled = $4)
           AND ($5::BOOLEAN OR deleted = FALSE)
         ORDER BY code, id
         LIMIT $6 OFFSET $7",
    )
    .bind(query.code.as_deref())
    .bind(query.name.as_deref())
    .bind(query.status.as_deref())
    .bind(query.enabled)
    .bind(query.include_deleted.unwrap_or(false))
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;
    for row in &rows {
        cache_type(row);
    }
    Ok((rows, has_more))
}

pub async fn get_dictionary_type_for_platform(
    pool: &PgPool,
    type_id: &str,
) -> Result<Option<DictionaryType>> {
    let type_id = required("dictionary_type_id", type_id)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, DictionaryType>(
        "SELECT id, code, name, label, status, enabled, remark, deleted, version,
                created_at, updated_at
         FROM dictionary_types
         WHERE id = $1 AND deleted = FALSE",
    )
    .bind(type_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if let Some(row) = &row {
        cache_type(row);
    }
    Ok(row)
}

pub async fn create_dictionary_type_for_platform(
    pool: &PgPool,
    request: &CreateDictionaryTypeRequest,
) -> Result<DictionaryType> {
    let code = required("dictionary_type_code", &request.code)?;
    let name = required("dictionary_type_name", &request.name)?;
    let label = required(
        "dictionary_type_label",
        request.label.as_deref().unwrap_or(&name),
    )?;
    let status = request
        .status
        .as_deref()
        .map(|value| status("dictionary_type_status", value, false))
        .transpose()?
        .unwrap_or_else(|| DICTIONARY_STATUS_ACTIVE.to_string());
    let enabled = request.enabled.unwrap_or(true);
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, DictionaryType>(
        "INSERT INTO dictionary_types
            (id, code, name, label, status, enabled, remark)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, code, name, label, status, enabled, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(code)
    .bind(name)
    .bind(label)
    .bind(status)
    .bind(enabled)
    .bind(optional_remark(request.remark.as_deref()))
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    invalidate_after_write();
    Ok(row)
}

pub async fn update_dictionary_type_for_platform(
    pool: &PgPool,
    type_id: &str,
    request: &UpdateDictionaryTypeRequest,
) -> Result<Option<DictionaryType>> {
    let type_id = required("dictionary_type_id", type_id)?;
    let mut transaction = global_transaction(pool).await?;
    let current = sqlx::query_as::<_, DictionaryType>(
        "SELECT id, code, name, label, status, enabled, remark, deleted, version,
                created_at, updated_at
         FROM dictionary_types WHERE id = $1 AND deleted = FALSE FOR UPDATE",
    )
    .bind(&type_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if let Some(expected) = request.version {
        if expected != current.version {
            bail!("dictionary_version_conflict");
        }
    }
    let code = request
        .code
        .as_deref()
        .map(|value| required("dictionary_type_code", value))
        .transpose()?
        .unwrap_or(current.code);
    let name = request
        .name
        .as_deref()
        .map(|value| required("dictionary_type_name", value))
        .transpose()?
        .unwrap_or(current.name);
    let label = request
        .label
        .as_deref()
        .map(|value| required("dictionary_type_label", value))
        .transpose()?
        .unwrap_or(current.label);
    let status = request
        .status
        .as_deref()
        .map(|value| status("dictionary_type_status", value, false))
        .transpose()?
        .unwrap_or(current.status);
    let enabled = request.enabled.unwrap_or(current.enabled);
    let remark = request
        .remark
        .as_ref()
        .map(|value| optional_remark(value.as_deref()))
        .unwrap_or(current.remark);
    let row = sqlx::query_as::<_, DictionaryType>(
        "UPDATE dictionary_types
         SET code = $2, name = $3, label = $4, status = $5, enabled = $6,
             remark = $7, version = version + 1, updated_at = NOW()
         WHERE id = $1
         RETURNING id, code, name, label, status, enabled, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(&type_id)
    .bind(code)
    .bind(name)
    .bind(label)
    .bind(status)
    .bind(enabled)
    .bind(remark)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    invalidate_after_write();
    Ok(Some(row))
}

pub async fn deactivate_dictionary_type_for_platform(
    pool: &PgPool,
    type_id: &str,
) -> Result<Option<DictionaryType>> {
    let type_id = required("dictionary_type_id", type_id)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, DictionaryType>(
        "UPDATE dictionary_types
         SET enabled = FALSE, status = $2, version = version + 1, updated_at = NOW()
         WHERE id = $1 AND deleted = FALSE
         RETURNING id, code, name, label, status, enabled, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(type_id)
    .bind(DICTIONARY_STATUS_DISABLED)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if row.is_some() {
        invalidate_after_write();
    }
    Ok(row)
}

pub async fn delete_dictionary_type_for_platform(
    pool: &PgPool,
    type_id: &str,
) -> Result<Option<DictionaryType>> {
    let type_id = required("dictionary_type_id", type_id)?;
    let mut transaction = global_transaction(pool).await?;
    let has_data: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM dictionary_data
             WHERE dictionary_type_id = $1 AND deleted = FALSE
         )",
    )
    .bind(&type_id)
    .fetch_one(&mut *transaction)
    .await?;
    if has_data {
        bail!("dictionary_type_has_data");
    }
    let row = sqlx::query_as::<_, DictionaryType>(
        "UPDATE dictionary_types
         SET deleted = TRUE, enabled = FALSE, status = $2,
             version = version + 1, updated_at = NOW()
         WHERE id = $1 AND deleted = FALSE
         RETURNING id, code, name, label, status, enabled, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(type_id)
    .bind(DICTIONARY_STATUS_DELETED)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if row.is_some() {
        invalidate_after_write();
    }
    Ok(row)
}

pub async fn list_dictionary_data_for_platform(
    pool: &PgPool,
    query: &DictionaryDataListQuery,
    limit: i64,
    offset: i64,
) -> Result<(Vec<DictionaryData>, bool)> {
    let (limit, offset) = list_limit_offset(limit, offset);
    let mut transaction = global_transaction(pool).await?;
    let mut rows = sqlx::query_as::<_, DictionaryData>(
        "SELECT data.id, data.dictionary_type_id, data.code, data.name, data.label,
                data.value, data.sort_order, data.is_default, data.enabled,
                data.status, data.remark, data.deleted, data.version,
                data.created_at, data.updated_at
         FROM dictionary_data AS data
         INNER JOIN dictionary_types AS dictionary_type
           ON dictionary_type.id = data.dictionary_type_id
         WHERE ($1::TEXT IS NULL OR data.dictionary_type_id = $1)
           AND ($2::TEXT IS NULL OR dictionary_type.code = $2)
           AND ($3::TEXT IS NULL OR data.code ILIKE '%' || $3 || '%')
           AND ($4::TEXT IS NULL OR data.label ILIKE '%' || $4 || '%')
           AND ($5::TEXT IS NULL OR data.value ILIKE '%' || $5 || '%')
           AND ($6::TEXT IS NULL OR data.status = $6)
           AND ($7::BOOLEAN IS NULL OR data.enabled = $7)
           AND ($8::BOOLEAN OR (data.deleted = FALSE AND dictionary_type.deleted = FALSE))
         ORDER BY data.dictionary_type_id, data.sort_order, data.code, data.id
         LIMIT $9 OFFSET $10",
    )
    .bind(query.dictionary_type_id.as_deref())
    .bind(query.type_code.as_deref())
    .bind(query.code.as_deref())
    .bind(query.label.as_deref())
    .bind(query.value.as_deref())
    .bind(query.status.as_deref())
    .bind(query.enabled)
    .bind(query.include_deleted.unwrap_or(false))
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;
    for row in &rows {
        cache_data(row);
    }
    Ok((rows, has_more))
}

pub async fn get_dictionary_data_for_platform(
    pool: &PgPool,
    data_id: &str,
) -> Result<Option<DictionaryData>> {
    let data_id = required("dictionary_data_id", data_id)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, DictionaryData>(
        "SELECT id, dictionary_type_id, code, name, label, value, sort_order,
                is_default, enabled, status, remark, deleted, version,
                created_at, updated_at
         FROM dictionary_data WHERE id = $1 AND deleted = FALSE",
    )
    .bind(data_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if let Some(row) = &row {
        cache_data(row);
    }
    Ok(row)
}

async fn ensure_dictionary_type_exists(
    transaction: &mut Transaction<'_, Postgres>,
    type_id: &str,
) -> Result<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM dictionary_types WHERE id = $1 AND deleted = FALSE
         )",
    )
    .bind(type_id)
    .fetch_one(&mut **transaction)
    .await?;
    if !exists {
        bail!("dictionary_type_not_found");
    }
    Ok(())
}

pub async fn create_dictionary_data_for_platform(
    pool: &PgPool,
    request: &CreateDictionaryDataRequest,
) -> Result<DictionaryData> {
    let type_id = required("dictionary_type_id", &request.dictionary_type_id)?;
    let label = required("dictionary_data_label", &request.label)?;
    let value = required("dictionary_data_value", &request.value)?;
    let code = required(
        "dictionary_data_code",
        request.code.as_deref().unwrap_or(&value),
    )?;
    let name = required(
        "dictionary_data_name",
        request.name.as_deref().unwrap_or(&label),
    )?;
    let status = request
        .status
        .as_deref()
        .map(|value| status("dictionary_data_status", value, false))
        .transpose()?
        .unwrap_or_else(|| DICTIONARY_STATUS_ACTIVE.to_string());
    let sort_order = sort_order(request.sort_order.unwrap_or(0))?;
    let mut transaction = global_transaction(pool).await?;
    ensure_dictionary_type_exists(&mut transaction, &type_id).await?;
    let row = sqlx::query_as::<_, DictionaryData>(
        "INSERT INTO dictionary_data
            (id, dictionary_type_id, code, name, label, value, sort_order,
             is_default, enabled, status, remark)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, dictionary_type_id, code, name, label, value, sort_order,
                   is_default, enabled, status, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(type_id)
    .bind(code)
    .bind(name)
    .bind(label)
    .bind(value)
    .bind(sort_order)
    .bind(request.is_default.unwrap_or(false))
    .bind(request.enabled.unwrap_or(true))
    .bind(status)
    .bind(optional_remark(request.remark.as_deref()))
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    invalidate_after_write();
    Ok(row)
}

pub async fn update_dictionary_data_for_platform(
    pool: &PgPool,
    data_id: &str,
    request: &UpdateDictionaryDataRequest,
) -> Result<Option<DictionaryData>> {
    let data_id = required("dictionary_data_id", data_id)?;
    let mut transaction = global_transaction(pool).await?;
    let current = sqlx::query_as::<_, DictionaryData>(
        "SELECT id, dictionary_type_id, code, name, label, value, sort_order,
                is_default, enabled, status, remark, deleted, version,
                created_at, updated_at
         FROM dictionary_data WHERE id = $1 AND deleted = FALSE FOR UPDATE",
    )
    .bind(&data_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if let Some(expected) = request.version {
        if expected != current.version {
            bail!("dictionary_version_conflict");
        }
    }
    let code = request
        .code
        .as_deref()
        .map(|value| required("dictionary_data_code", value))
        .transpose()?
        .unwrap_or(current.code);
    let name = request
        .name
        .as_deref()
        .map(|value| required("dictionary_data_name", value))
        .transpose()?
        .unwrap_or(current.name);
    let label = request
        .label
        .as_deref()
        .map(|value| required("dictionary_data_label", value))
        .transpose()?
        .unwrap_or(current.label);
    let value = request
        .value
        .as_deref()
        .map(|value| required("dictionary_data_value", value))
        .transpose()?
        .unwrap_or(current.value);
    let sort_order = sort_order(request.sort_order.unwrap_or(current.sort_order))?;
    let is_default = request.is_default.unwrap_or(current.is_default);
    let enabled = request.enabled.unwrap_or(current.enabled);
    let status = request
        .status
        .as_deref()
        .map(|value| status("dictionary_data_status", value, false))
        .transpose()?
        .unwrap_or(current.status);
    let remark = request
        .remark
        .as_ref()
        .map(|value| optional_remark(value.as_deref()))
        .unwrap_or(current.remark);
    let row = sqlx::query_as::<_, DictionaryData>(
        "UPDATE dictionary_data
         SET code = $2, name = $3, label = $4, value = $5, sort_order = $6,
             is_default = $7, enabled = $8, status = $9, remark = $10,
             version = version + 1, updated_at = NOW()
         WHERE id = $1
         RETURNING id, dictionary_type_id, code, name, label, value, sort_order,
                   is_default, enabled, status, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(&data_id)
    .bind(code)
    .bind(name)
    .bind(label)
    .bind(value)
    .bind(sort_order)
    .bind(is_default)
    .bind(enabled)
    .bind(status)
    .bind(remark)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    invalidate_after_write();
    Ok(Some(row))
}

pub async fn deactivate_dictionary_data_for_platform(
    pool: &PgPool,
    data_id: &str,
) -> Result<Option<DictionaryData>> {
    let data_id = required("dictionary_data_id", data_id)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, DictionaryData>(
        "UPDATE dictionary_data
         SET enabled = FALSE, status = $2, version = version + 1, updated_at = NOW()
         WHERE id = $1 AND deleted = FALSE
         RETURNING id, dictionary_type_id, code, name, label, value, sort_order,
                   is_default, enabled, status, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(data_id)
    .bind(DICTIONARY_STATUS_DISABLED)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if row.is_some() {
        invalidate_after_write();
    }
    Ok(row)
}

pub async fn delete_dictionary_data_for_platform(
    pool: &PgPool,
    data_id: &str,
) -> Result<Option<DictionaryData>> {
    let data_id = required("dictionary_data_id", data_id)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, DictionaryData>(
        "UPDATE dictionary_data
         SET deleted = TRUE, enabled = FALSE, status = $2,
             version = version + 1, updated_at = NOW()
         WHERE id = $1 AND deleted = FALSE
         RETURNING id, dictionary_type_id, code, name, label, value, sort_order,
                   is_default, enabled, status, remark, deleted, version,
                   created_at, updated_at",
    )
    .bind(data_id)
    .bind(DICTIONARY_STATUS_DELETED)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if row.is_some() {
        invalidate_after_write();
    }
    Ok(row)
}
