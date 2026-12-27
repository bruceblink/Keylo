//! Read and change departments inside an authorized organization transaction.

use super::department_input::{DepartmentInput, DepartmentQuery, DepartmentStatus};
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(Clone, FromRow, Serialize)]
pub(super) struct Department {
    pub id: String,
    pub code: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub parent_name: Option<String>,
    pub sort_order: i32,
    pub status: String,
    pub child_count: i64,
    #[serde(skip)]
    version: i64,
}

impl Department {
    /// Include derived parent and child information in the strong version.
    pub fn etag(&self, organization: &str) -> String {
        let bytes = serde_json::to_vec(&(organization, self.version, self))
            .expect("department fields serialize");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }
}

const FIELDS: &str = "d.id, d.code, d.name, d.parent_id, parent.name AS parent_name,
    d.sort_order, CASE WHEN d.active THEN 'active' ELSE 'disabled' END AS status,
    d.console_version AS version,
    (SELECT count(*) FROM departments child WHERE child.organization_id = d.organization_id
        AND child.parent_id = d.id) AS child_count";
const FROM: &str = "FROM departments d LEFT JOIN departments parent
    ON parent.id = d.parent_id AND parent.organization_id = d.organization_id";
const FILTER: &str = "WHERE d.organization_id = $1
    AND ($2::text IS NULL OR strpos(lower(d.code), lower($2)) > 0 OR strpos(lower(d.name), lower($2)) > 0)
    AND ($3::boolean IS NULL OR d.active = $3)
    AND ($4::text IS NULL OR d.parent_id = $4)";

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    query: &DepartmentQuery,
) -> Result<super::organization_pagination::PageResult<Department>> {
    let active = query.status.map(DepartmentStatus::active);
    let count = format!("SELECT count(*) FROM departments d {FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(org)
        .bind(&query.q)
        .bind(active)
        .bind(&query.parent_id)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT {FIELDS} {FROM} {FILTER} ORDER BY d.sort_order, d.code, d.id LIMIT $5 OFFSET $6"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(org)
        .bind(&query.q)
        .bind(active)
        .bind(&query.parent_id)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(super::organization_pagination::PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
) -> Result<Option<Department>> {
    let select = format!("SELECT {FIELDS} {FROM} WHERE d.organization_id = $1 AND d.id = $2");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(org)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

pub(super) async fn code_taken(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    code: &str,
    id: Option<&str>,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM departments
        WHERE organization_id = $1 AND code = $2 AND ($3::text IS NULL OR id <> $3))",
    )
    .bind(org)
    .bind(code)
    .bind(id)
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) async fn valid_parent(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: Option<&str>,
    parent: Option<&str>,
) -> Result<ParentCheck> {
    let Some(parent) = parent else {
        return Ok(ParentCheck::Valid);
    };
    let found: Option<bool> =
        sqlx::query_scalar("SELECT active FROM departments WHERE organization_id = $1 AND id = $2")
            .bind(org)
            .bind(parent)
            .fetch_optional(&mut **tx)
            .await?;
    match found {
        None => return Ok(ParentCheck::Missing),
        Some(false) => return Ok(ParentCheck::Invalid),
        Some(true) => {}
    }
    if let Some(id) = id {
        let cycle: bool = sqlx::query_scalar(
            "WITH RECURSIVE ancestors AS (
                SELECT id, parent_id FROM departments WHERE organization_id = $1 AND id = $2
                UNION
                SELECT d.id, d.parent_id FROM departments d JOIN ancestors a ON d.id = a.parent_id
                    WHERE d.organization_id = $1
             ) SELECT EXISTS(SELECT 1 FROM ancestors WHERE id = $3)",
        )
        .bind(org)
        .bind(parent)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
        if cycle {
            return Ok(ParentCheck::Invalid);
        }
    }
    Ok(ParentCheck::Valid)
}

pub(super) enum ParentCheck {
    Valid,
    Missing,
    Invalid,
}

pub(super) async fn active_children(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM departments
        WHERE organization_id = $1 AND parent_id = $2 AND active)",
    )
    .bind(org)
    .bind(id)
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) async fn create(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    input: &DepartmentInput,
) -> Result<()> {
    sqlx::query("INSERT INTO departments (id, tenant_id, organization_id, code, name, parent_id, sort_order)
        VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6)")
        .bind(id).bind(org).bind(&input.code).bind(&input.name).bind(&input.parent_id).bind(input.sort_order)
        .execute(&mut **tx).await?;
    Ok(())
}

pub(super) async fn replace(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    input: &DepartmentInput,
) -> Result<()> {
    let changed = sqlx::query(
        "UPDATE departments SET code = $3, name = $4, parent_id = $5,
        sort_order = $6, updated_at = clock_timestamp() WHERE organization_id = $1 AND id = $2",
    )
    .bind(org)
    .bind(id)
    .bind(&input.code)
    .bind(&input.name)
    .bind(&input.parent_id)
    .bind(input.sort_order)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(changed == 1, "department not updated");
    Ok(())
}

pub(super) async fn status(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    active: bool,
) -> Result<()> {
    let changed = sqlx::query(
        "UPDATE departments SET active = $3, updated_at = clock_timestamp()
        WHERE organization_id = $1 AND id = $2",
    )
    .bind(org)
    .bind(id)
    .bind(active)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(changed == 1, "department status not updated");
    Ok(())
}
