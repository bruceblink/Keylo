//! Store owner-scoped export jobs. File bytes are returned only by the download query.

use super::organization_pagination::{Page, PageResult};
use anyhow::Result;
use serde::Serialize;
use sqlx::{Postgres, Transaction};

const VIEW: &str = "id, 'dictionary_csv_export'::text AS kind, dictionary_code, status,
    attempt_count, error_code,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at";
const OWNER: &str = "tenant_id = current_setting('keylo.tenant_id')
    AND organization_id = $1 AND actor_id = $2";

#[derive(Clone, Serialize, sqlx::FromRow)]
pub(super) struct JobView {
    pub id: String,
    pub kind: String,
    pub dictionary_code: String,
    pub status: String,
    pub attempt_count: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

pub(super) async fn enqueue(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    principal: &str,
    id: &str,
    code: &str,
    source_version: i64,
) -> Result<JobView> {
    let query = format!(
        "INSERT INTO console_export_jobs
         (id, tenant_id, organization_id, actor_id, principal_id, dictionary_code, source_version)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6) RETURNING {VIEW}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .bind(org)
        .bind(actor)
        .bind(principal)
        .bind(code)
        .bind(source_version)
        .fetch_one(&mut **tx)
        .await?)
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
) -> Result<Option<JobView>> {
    let query = format!("SELECT {VIEW} FROM console_export_jobs WHERE {OWNER} AND id = $3");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    page: Page,
) -> Result<PageResult<JobView>> {
    let query = format!(
        "SELECT {VIEW} FROM console_export_jobs WHERE {OWNER}
         ORDER BY console_export_jobs.created_at DESC, id DESC LIMIT $3 OFFSET $4"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(i64::from(page.size))
        .bind(page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let count = format!("SELECT count(*) FROM console_export_jobs WHERE {OWNER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(org)
        .bind(actor)
        .fetch_one(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: page.pagination(total as u64),
    })
}

/// A running job cannot be cancelled after a worker has claimed it.
pub(super) async fn cancel(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
) -> Result<Option<JobView>> {
    let query = format!(
        "UPDATE console_export_jobs SET status = 'cancelled', updated_at = clock_timestamp()
         WHERE {OWNER} AND id = $3 AND status = 'queued' RETURNING {VIEW}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

#[derive(sqlx::FromRow)]
struct JobContent {
    #[sqlx(flatten)]
    view: JobView,
    content: Vec<u8>,
}

pub(super) async fn content(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
) -> Result<Option<(JobView, Vec<u8>)>> {
    let query = format!(
        "SELECT {VIEW}, content FROM console_export_jobs
         WHERE {OWNER} AND id = $3 AND status = 'succeeded'"
    );
    let row: Option<JobContent> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|file| (file.view, file.content)))
}
