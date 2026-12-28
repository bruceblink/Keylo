//! Store owner-scoped dictionary jobs. Export bytes are returned only on download.

use super::{dictionary_job_query::Query, organization_pagination::PageResult};
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};

const VIEW: &str =
    "id, kind, dictionary_code, status, attempt_count, error_code, file_id, applied_version,
    to_char(result_deleted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS result_deleted_at,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS updated_at";
const OWNER: &str = "tenant_id = current_setting('keylo.tenant_id')
    AND organization_id = $1 AND actor_id = $2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobKind {
    Export,
    Import,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Export => "dictionary_csv_export",
            Self::Import => "dictionary_csv_import",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "dictionary_csv_export" => Some(Self::Export),
            "dictionary_csv_import" => Some(Self::Import),
            _ => None,
        }
    }
}

#[derive(Clone, Serialize, sqlx::FromRow)]
pub(super) struct JobView {
    pub id: String,
    pub kind: String,
    pub dictionary_code: String,
    pub status: String,
    pub attempt_count: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_deleted_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Bind the representation to the owner and all visible state, including removal.
pub(super) fn etag(org: &str, actor: &str, job: &JobView) -> String {
    let bytes = serde_json::to_vec(&("dictionary-job", org, actor, job))
        .expect("dictionary job view serializes");
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

pub(super) struct NewJob<'a> {
    pub organization: &'a str,
    pub actor: &'a str,
    pub principal: &'a str,
    pub id: &'a str,
    pub code: &'a str,
    pub source_version: i64,
    pub kind: JobKind,
    pub file_id: Option<&'a str>,
}

pub(super) async fn enqueue(
    tx: &mut Transaction<'_, Postgres>,
    job: NewJob<'_>,
) -> Result<JobView> {
    let query = format!(
        "INSERT INTO console_dictionary_jobs
         (id, tenant_id, organization_id, actor_id, principal_id, dictionary_code, source_version, kind, file_id)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6, $7, $8) RETURNING {VIEW}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(job.id)
        .bind(job.organization)
        .bind(job.actor)
        .bind(job.principal)
        .bind(job.code)
        .bind(job.source_version)
        .bind(job.kind.as_str())
        .bind(job.file_id)
        .fetch_one(&mut **tx)
        .await?)
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
    kinds: &[JobKind],
) -> Result<Option<JobView>> {
    let query = format!(
        "SELECT {VIEW} FROM console_dictionary_jobs WHERE {OWNER} AND id = $3 AND kind = ANY($4)"
    );
    let kinds: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .bind(kinds)
        .fetch_optional(&mut **tx)
        .await?)
}

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    kinds: &[JobKind],
    filters: Query,
) -> Result<PageResult<JobView>> {
    let query = format!(
        "SELECT {VIEW} FROM console_dictionary_jobs WHERE {OWNER} AND kind = ANY($3)
         AND ($4::text IS NULL OR kind = $4)
         AND ($5::text IS NULL OR status = $5)
         AND ($6::text IS NULL OR strpos(dictionary_code, $6) > 0)
         ORDER BY console_dictionary_jobs.created_at DESC, id DESC LIMIT $7 OFFSET $8"
    );
    let kinds: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    let items = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(&kinds)
        .bind(filters.kind.map(JobKind::as_str))
        .bind(filters.status)
        .bind(filters.q.as_deref())
        .bind(i64::from(filters.page.size))
        .bind(filters.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let count = format!(
        "SELECT count(*) FROM console_dictionary_jobs WHERE {OWNER} AND kind = ANY($3)
         AND ($4::text IS NULL OR kind = $4)
         AND ($5::text IS NULL OR status = $5)
         AND ($6::text IS NULL OR strpos(dictionary_code, $6) > 0)"
    );
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(org)
        .bind(actor)
        .bind(kinds)
        .bind(filters.kind.map(JobKind::as_str))
        .bind(filters.status)
        .bind(filters.q.as_deref())
        .fetch_one(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: filters.page.pagination(total as u64),
    })
}

/// A running job cannot be cancelled after a worker has claimed it.
pub(super) async fn cancel(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
    kind: JobKind,
) -> Result<Option<JobView>> {
    let query = format!(
        "UPDATE console_dictionary_jobs SET status = 'cancelled', updated_at = clock_timestamp()
         WHERE {OWNER} AND id = $3 AND kind = $4 AND status = 'queued' RETURNING {VIEW}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .bind(kind.as_str())
        .fetch_optional(&mut **tx)
        .await?)
}

#[derive(sqlx::FromRow)]
struct JobContent {
    #[sqlx(flatten)]
    view: JobView,
    content: Option<Vec<u8>>,
}

pub(super) async fn content(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
) -> Result<Option<(JobView, Option<Vec<u8>>)>> {
    let query = format!(
        "SELECT {VIEW}, content FROM console_dictionary_jobs
         WHERE {OWNER} AND id = $3 AND kind = 'dictionary_csv_export'"
    );
    let row: Option<JobContent> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|file| (file.view, file.content)))
}

/// Lock only the current actor's export before checking its version and state.
pub(super) async fn lock_export(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
) -> Result<Option<JobView>> {
    let query = format!(
        "SELECT {VIEW} FROM console_dictionary_jobs WHERE {OWNER} AND id = $3
         AND kind = 'dictionary_csv_export' FOR UPDATE"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// Remove only CSV bytes; retain the original job outcome and timestamps.
pub(super) async fn remove_result(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    id: &str,
) -> Result<JobView> {
    let query = format!(
        "UPDATE console_dictionary_jobs SET content = NULL, result_deleted_at = clock_timestamp()
         WHERE {OWNER} AND id = $3 AND kind = 'dictionary_csv_export' AND status = 'succeeded'
           AND content IS NOT NULL AND result_deleted_at IS NULL RETURNING {VIEW}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?)
}
