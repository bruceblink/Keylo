//! SQL reads always include the organization key, in addition to database RLS.

use super::{
    input::{Dictionary, DictionaryItem},
    query::Query,
    DictionaryScope,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::{types::Json, FromRow, Postgres, Transaction};

pub(crate) async fn count(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
) -> Result<i64> {
    Ok(match scope {
        DictionaryScope::Platform => {
            sqlx::query_scalar("SELECT count(*) FROM console_platform_dictionaries WHERE deleted_at IS NULL")
                .fetch_one(&mut **tx)
                .await?
        }
        DictionaryScope::Organization(org) => {
            sqlx::query_scalar(
                "SELECT count(*) FROM console_organization_dictionaries
            WHERE organization_id = $1 AND tenant_id = current_setting('keylo.tenant_id') AND deleted_at IS NULL",
            )
            .bind(org)
            .fetch_one(&mut **tx)
            .await?
        }
    })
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

// The correlated subqueries preserve the caller's item order in both scopes.
const PLATFORM_READ: &str = "SELECT d.code, d.name, d.enabled, d.is_public, d.version,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('value', i.value, 'label', i.label,
        'enabled', i.enabled, 'is_public', i.is_public) ORDER BY i.position)
        FROM console_platform_dictionary_items i WHERE i.code = d.code), '[]'::jsonb) AS items
    FROM console_platform_dictionaries d";
const ORGANIZATION_READ: &str = "SELECT d.code, d.name, d.enabled, d.is_public, d.version,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('value', i.value, 'label', i.label,
        'enabled', i.enabled, 'is_public', i.is_public) ORDER BY i.position)
        FROM console_organization_dictionary_items i WHERE i.tenant_id = d.tenant_id
        AND i.organization_id = d.organization_id AND i.code = d.code), '[]'::jsonb) AS items
    FROM console_organization_dictionaries d";

pub(crate) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    code: &str,
) -> Result<Option<StoredDictionary>> {
    let row = match scope {
        DictionaryScope::Platform => {
            let sql = format!("{PLATFORM_READ} WHERE d.code = $1 AND d.deleted_at IS NULL");
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(code)
                .fetch_optional(&mut **tx)
                .await?
        }
        DictionaryScope::Organization(org) => {
            let sql = format!(
                "{ORGANIZATION_READ} WHERE d.organization_id = $1 AND d.code = $2
                AND d.tenant_id = current_setting('keylo.tenant_id') AND d.deleted_at IS NULL"
            );
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(org)
                .bind(code)
                .fetch_optional(&mut **tx)
                .await?
        }
    };
    Ok(row)
}

pub(crate) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    query: Query,
) -> Result<crate::keylo_console::organization_pagination::PageResult<Dictionary>> {
    let limit = i64::from(query.page.size);
    let offset = query.page.offset();
    let search = query.q.as_deref();
    let (rows, total): (Vec<StoredDictionary>, i64) = match scope {
        DictionaryScope::Platform => {
            let sql = format!(
                "{PLATFORM_READ} WHERE d.deleted_at IS NULL AND ($1::text IS NULL OR strpos(lower(d.code), $1) > 0
                    OR strpos(lower(d.name), $1) > 0)
                    AND ($2::boolean IS NULL OR d.enabled = $2)
                    AND ($3::boolean IS NULL OR d.is_public = $3)
                    ORDER BY d.code LIMIT $4 OFFSET $5"
            );
            let rows = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(search)
                .bind(query.enabled)
                .bind(query.is_public)
                .bind(limit)
                .bind(offset)
                .fetch_all(&mut **tx)
                .await?;
            let total: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM console_platform_dictionaries d
                 WHERE d.deleted_at IS NULL AND ($1::text IS NULL OR strpos(lower(d.code), $1) > 0
                    OR strpos(lower(d.name), $1) > 0)
                    AND ($2::boolean IS NULL OR d.enabled = $2)
                    AND ($3::boolean IS NULL OR d.is_public = $3)",
            )
            .bind(search)
            .bind(query.enabled)
            .bind(query.is_public)
            .fetch_one(&mut **tx)
            .await?;
            (rows, total)
        }
        DictionaryScope::Organization(org) => {
            let sql = format!(
                "{ORGANIZATION_READ} WHERE d.organization_id = $1
                    AND d.tenant_id = current_setting('keylo.tenant_id')
                    AND d.deleted_at IS NULL AND ($2::text IS NULL OR strpos(lower(d.code), $2) > 0
                        OR strpos(lower(d.name), $2) > 0)
                    AND ($3::boolean IS NULL OR d.enabled = $3)
                    AND ($4::boolean IS NULL OR d.is_public = $4)
                    ORDER BY d.code LIMIT $5 OFFSET $6"
            );
            let rows = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(org)
                .bind(search)
                .bind(query.enabled)
                .bind(query.is_public)
                .bind(limit)
                .bind(offset)
                .fetch_all(&mut **tx)
                .await?;
            let total = sqlx::query_scalar(
                "SELECT count(*) FROM console_organization_dictionaries d
                 WHERE d.organization_id = $1 AND d.tenant_id = current_setting('keylo.tenant_id')
                    AND d.deleted_at IS NULL AND ($2::text IS NULL OR strpos(lower(d.code), $2) > 0
                        OR strpos(lower(d.name), $2) > 0)
                    AND ($3::boolean IS NULL OR d.enabled = $3)
                    AND ($4::boolean IS NULL OR d.is_public = $4)",
            )
            .bind(org)
            .bind(search)
            .bind(query.enabled)
            .bind(query.is_public)
            .fetch_one(&mut **tx)
            .await?;
            (rows, total)
        }
    };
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

/// Insert only if the code is unused in this scope.
pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    data: &Dictionary,
) -> Result<bool> {
    let affected = match scope {
        DictionaryScope::Platform => sqlx::query(
            "INSERT INTO console_platform_dictionaries
            (code, name, enabled, is_public) VALUES ($1, $2, $3, $4) ON CONFLICT (code) DO NOTHING",
        )
        .bind(&data.code)
        .bind(&data.name)
        .bind(data.enabled)
        .bind(data.is_public)
        .execute(&mut **tx)
        .await?
        .rows_affected(),
        DictionaryScope::Organization(org) => sqlx::query(
            "INSERT INTO console_organization_dictionaries
            (tenant_id, organization_id, code, name, enabled, is_public)
            VALUES (current_setting('keylo.tenant_id'), $1, $2, $3, $4, $5)
            ON CONFLICT (organization_id, code) DO NOTHING",
        )
        .bind(org)
        .bind(&data.code)
        .bind(&data.name)
        .bind(data.enabled)
        .bind(data.is_public)
        .execute(&mut **tx)
        .await?
        .rows_affected(),
    };
    if affected == 1 {
        insert_items(tx, scope, data).await?;
    }
    Ok(affected == 1)
}

/// Increase the version on every replacement, even when the content is identical.
pub(crate) async fn replace(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    data: &Dictionary,
) -> Result<i64> {
    let version = match scope {
        DictionaryScope::Platform => {
            let version = sqlx::query_scalar(
                "UPDATE console_platform_dictionaries
                SET name = $2, enabled = $3, is_public = $4, version = version + 1
                WHERE code = $1 AND deleted_at IS NULL RETURNING version",
            )
            .bind(&data.code)
            .bind(&data.name)
            .bind(data.enabled)
            .bind(data.is_public)
            .fetch_one(&mut **tx)
            .await?;
            sqlx::query("DELETE FROM console_platform_dictionary_items WHERE code = $1")
                .bind(&data.code)
                .execute(&mut **tx)
                .await?;
            version
        }
        DictionaryScope::Organization(org) => {
            let version = sqlx::query_scalar("UPDATE console_organization_dictionaries
                SET name = $3, enabled = $4, is_public = $5, version = version + 1
                WHERE organization_id = $1 AND code = $2 AND tenant_id = current_setting('keylo.tenant_id')
                    AND deleted_at IS NULL RETURNING version")
                .bind(org).bind(&data.code).bind(&data.name).bind(data.enabled).bind(data.is_public).fetch_one(&mut **tx).await?;
            sqlx::query("DELETE FROM console_organization_dictionary_items WHERE organization_id = $1 AND code = $2
                AND tenant_id = current_setting('keylo.tenant_id')")
                .bind(org).bind(&data.code).execute(&mut **tx).await?;
            version
        }
    };
    insert_items(tx, scope, data).await?;
    Ok(version)
}

async fn insert_items(
    tx: &mut Transaction<'_, Postgres>,
    scope: DictionaryScope<'_>,
    data: &Dictionary,
) -> Result<()> {
    let values: Vec<_> = data.items.iter().map(|i| i.value.as_str()).collect();
    let labels: Vec<_> = data.items.iter().map(|i| i.label.as_str()).collect();
    let enabled: Vec<_> = data.items.iter().map(|i| i.enabled).collect();
    let public: Vec<_> = data.items.iter().map(|i| i.is_public).collect();
    match scope {
        DictionaryScope::Platform => {
            sqlx::query("INSERT INTO console_platform_dictionary_items (code, position, value, label, enabled, is_public)
                SELECT $1, (position - 1)::smallint, value, label, enabled, is_public
                FROM unnest($2::text[], $3::text[], $4::boolean[], $5::boolean[])
                WITH ORDINALITY AS i(value, label, enabled, is_public, position)")
                .bind(&data.code).bind(&values).bind(&labels).bind(&enabled).bind(&public).execute(&mut **tx).await?;
        }
        DictionaryScope::Organization(org) => {
            sqlx::query("INSERT INTO console_organization_dictionary_items
                (tenant_id, organization_id, code, position, value, label, enabled, is_public)
                SELECT current_setting('keylo.tenant_id'), $1, $2, (position - 1)::smallint, value, label, enabled, is_public
                FROM unnest($3::text[], $4::text[], $5::boolean[], $6::boolean[])
                WITH ORDINALITY AS i(value, label, enabled, is_public, position)")
                .bind(org).bind(&data.code).bind(&values).bind(&labels).bind(&enabled).bind(&public).execute(&mut **tx).await?;
        }
    }
    Ok(())
}
