//! Dictionary definitions and items share a scope key. RLS checks the verified transaction scope.

use super::{
    input::{Dictionary, DictionaryItem},
    query::Query,
    DictionaryScope,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::{types::Json, FromRow, Postgres, Transaction};

fn scope_key<'a>(scope: DictionaryScope<'a>) -> (&'static str, &'a str) {
    match scope {
        DictionaryScope::Platform => ("platform", ""),
        DictionaryScope::Organization(org) => ("organization", org),
    }
}

pub(crate) async fn count(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
) -> Result<i64> {
    let (kind, id) = scope_key(scope);
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM console_dictionaries
         WHERE scope_type = $1 AND scope_id = $2 AND deleted_at IS NULL",
    )
    .bind(kind)
    .bind(id)
    .fetch_one(&mut **tx)
    .await?)
}

pub(crate) fn etag(scope: DictionaryScope<'_>, code: &str, version: i64) -> String {
    let bytes = serde_json::to_vec(&("dictionary", scope.organization_id(), code, version))
        .expect("dictionary identity serializes");
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

#[derive(FromRow)]
pub(crate) struct StoredDictionary {
    pub code: String,
    pub name: String,
    pub enabled: bool,
    pub is_public: bool,
    pub version: i64,
    items: Json<Vec<DictionaryItem>>,
}

impl StoredDictionary {
    pub(crate) fn into_dictionary(self) -> Dictionary {
        Dictionary {
            code: self.code,
            name: self.name,
            enabled: self.enabled,
            is_public: self.is_public,
            items: self.items.0,
        }
    }
}

// Item order is the stored position, and the complete scope key prevents cross-scope joins.
const READ: &str = "SELECT d.code, d.name, d.enabled, d.is_public, d.version,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('value', i.value, 'label', i.label,
        'enabled', i.enabled, 'is_public', i.is_public) ORDER BY i.position)
        FROM console_dictionary_items i WHERE i.scope_type = d.scope_type
        AND i.scope_id = d.scope_id AND i.code = d.code), '[]'::jsonb) AS items
    FROM console_dictionaries d";

pub(crate) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    code: &str,
) -> Result<Option<StoredDictionary>> {
    let (kind, id) = scope_key(scope);
    let sql = format!(
        "{READ} WHERE d.scope_type = $1 AND d.scope_id = $2
        AND d.code = $3 AND d.deleted_at IS NULL"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(kind)
        .bind(id)
        .bind(code)
        .fetch_optional(&mut **tx)
        .await?)
}

pub(crate) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    query: Query,
) -> Result<crate::keylo_console::organization_pagination::PageResult<Dictionary>> {
    let (kind, id) = scope_key(scope);
    let search = query.q.as_deref();
    let filter = "WHERE d.scope_type = $1 AND d.scope_id = $2 AND d.deleted_at IS NULL
        AND ($3::text IS NULL OR strpos(lower(d.code), $3) > 0 OR strpos(lower(d.name), $3) > 0)
        AND ($4::boolean IS NULL OR d.enabled = $4) AND ($5::boolean IS NULL OR d.is_public = $5)";
    let sql = format!("{READ} {filter} ORDER BY d.code LIMIT $6 OFFSET $7");
    let rows: Vec<StoredDictionary> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(kind)
        .bind(id)
        .bind(search)
        .bind(query.enabled)
        .bind(query.is_public)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM console_dictionaries d {filter}"
    )))
    .bind(kind)
    .bind(id)
    .bind(search)
    .bind(query.enabled)
    .bind(query.is_public)
    .fetch_one(&mut **tx)
    .await?;
    Ok(crate::keylo_console::organization_pagination::PageResult {
        items: rows
            .into_iter()
            .map(StoredDictionary::into_dictionary)
            .collect(),
        pagination: query.page.pagination(total as u64),
    })
}

/// Publication exposes only enabled, explicitly public dictionaries and items.
pub(crate) fn public_view(row: StoredDictionary) -> Option<serde_json::Value> {
    if !row.enabled || !row.is_public {
        return None;
    }
    let items: Vec<_> = row
        .items
        .0
        .into_iter()
        .filter(|item| item.enabled && item.is_public)
        .map(|item| serde_json::json!({"value":item.value, "label":item.label}))
        .collect();
    Some(serde_json::json!({"code":row.code, "name":row.name, "items":items}))
}

/// Insert only if the code is unused in this scope, including deleted definitions.
pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    data: &Dictionary,
) -> Result<bool> {
    let (kind, id) = scope_key(scope);
    let changed = sqlx::query(
        "INSERT INTO console_dictionaries
         (scope_type, scope_id, tenant_id, code, name, enabled, is_public)
         VALUES ($1, $2, CASE WHEN $1 = 'organization' THEN NULLIF(current_setting('keylo.tenant_id', true), '') END,
                 $3, $4, $5, $6) ON CONFLICT (scope_type, scope_id, code) DO NOTHING",
    )
    .bind(kind)
    .bind(id)
    .bind(&data.code)
    .bind(&data.name)
    .bind(data.enabled)
    .bind(data.is_public)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if changed == 1 {
        insert_items(tx, scope, data).await?;
    }
    Ok(changed == 1)
}

/// Increase the version on every replacement, even when the content is identical.
pub(crate) async fn replace(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    data: &Dictionary,
) -> Result<i64> {
    let (kind, id) = scope_key(scope);
    let version = sqlx::query_scalar(
        "UPDATE console_dictionaries SET name = $4, enabled = $5, is_public = $6, version = version + 1
         WHERE scope_type = $1 AND scope_id = $2 AND code = $3 AND deleted_at IS NULL RETURNING version",
    )
    .bind(kind)
    .bind(id)
    .bind(&data.code)
    .bind(&data.name)
    .bind(data.enabled)
    .bind(data.is_public)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM console_dictionary_items WHERE scope_type = $1 AND scope_id = $2 AND code = $3")
        .bind(kind)
        .bind(id)
        .bind(&data.code)
        .execute(&mut **tx)
        .await?;
    insert_items(tx, scope, data).await?;
    Ok(version)
}

async fn insert_items(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    data: &Dictionary,
) -> Result<()> {
    let (kind, id) = scope_key(scope);
    let values: Vec<_> = data.items.iter().map(|i| i.value.as_str()).collect();
    let labels: Vec<_> = data.items.iter().map(|i| i.label.as_str()).collect();
    let enabled: Vec<_> = data.items.iter().map(|i| i.enabled).collect();
    let public: Vec<_> = data.items.iter().map(|i| i.is_public).collect();
    sqlx::query(
        "INSERT INTO console_dictionary_items (scope_type, scope_id, code, position, value, label, enabled, is_public)
         SELECT $1, $2, $3, (position - 1)::smallint, value, label, enabled, is_public
         FROM unnest($4::text[], $5::text[], $6::boolean[], $7::boolean[])
         WITH ORDINALITY AS i(value, label, enabled, is_public, position)",
    )
    .bind(kind)
    .bind(id)
    .bind(&data.code)
    .bind(&values)
    .bind(&labels)
    .bind(&enabled)
    .bind(&public)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
