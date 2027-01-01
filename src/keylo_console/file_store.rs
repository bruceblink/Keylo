//! Store organization file metadata and content in the authorized transaction.

use super::{
    directory_query::DirectoryQuery,
    file_input::{FileInput, FileMetadata},
    organization_pagination::PageResult,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

// Metadata queries intentionally omit content. Render timestamps in UTC regardless
// of the connection's time zone.
const METADATA: &str = "id, name, media_type, size_bytes, status,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at";
const SCOPE: &str = "tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1";

/// File content is immutable. Its scoped ID identifies the version.
pub(super) fn etag(organization: &str, id: &str) -> String {
    let bytes = serde_json::to_vec(&("file", organization, id)).expect("file identity serializes");
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

/// Lock the file before checking references. The foreign key also protects
/// against concurrent inserts that do not use the organization write lock.
pub(super) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    id: &str,
) -> Result<bool> {
    let query = format!("SELECT id FROM console_files WHERE {SCOPE} AND id = $2 FOR UPDATE");
    let row: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.is_some())
}

pub(super) async fn referenced(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    id: &str,
) -> Result<bool> {
    let query = format!(
        "SELECT EXISTS (SELECT 1 FROM console_dictionary_jobs WHERE {SCOPE} AND file_id = $2)"
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?)
}

pub(super) async fn delete(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    id: &str,
) -> Result<()> {
    let query = format!("DELETE FROM console_files WHERE {SCOPE} AND id = $2");
    let changed = sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(id)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    anyhow::ensure!(changed == 1, "locked file was not deleted");
    Ok(())
}

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    query: &DirectoryQuery,
) -> Result<PageResult<FileMetadata>> {
    let filter = "AND ($2::text IS NULL OR strpos(lower(name), lower($2)) > 0)";
    let sql = format!(
        "SELECT {METADATA} FROM console_files WHERE {SCOPE}
         {filter} ORDER BY console_files.created_at DESC, id DESC LIMIT $3 OFFSET $4"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(organization)
        .bind(query.q.as_deref())
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let count_query = format!("SELECT count(*) FROM console_files WHERE {SCOPE} {filter}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_query))
        .bind(organization)
        .bind(query.q.as_deref())
        .fetch_one(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    id: &str,
) -> Result<Option<FileMetadata>> {
    let query = format!("SELECT {METADATA} FROM console_files WHERE {SCOPE} AND id = $2");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

#[derive(FromRow)]
struct FileContent {
    #[sqlx(flatten)]
    metadata: FileMetadata,
    content: Vec<u8>,
}

/// Fetch content only after the caller has checked the download permission.
pub(super) async fn content(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    id: &str,
) -> Result<Option<(FileMetadata, Vec<u8>)>> {
    let query = format!("SELECT {METADATA}, content FROM console_files WHERE {SCOPE} AND id = $2");
    let row: Option<FileContent> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|file| (file.metadata, file.content)))
}

/// The caller commits this insert together with its operation receipt and audit.
pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    input: &FileInput,
) -> Result<FileMetadata> {
    let id = Uuid::new_v4().to_string();
    let query = format!(
        "INSERT INTO console_files
         (id, tenant_id, organization_id, name, media_type, size_bytes, content)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6)
         RETURNING {METADATA}"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .bind(organization)
        .bind(&input.name)
        .bind(&input.media_type)
        .bind(input.content.len() as i64)
        .bind(input.content.as_slice())
        .fetch_one(&mut **tx)
        .await?)
}
