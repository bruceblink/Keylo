//! Store organization file metadata and content in the authorized transaction.

use super::{
    file_input::{FileInput, FileMetadata},
    organization_pagination::{Page, PageResult},
};
use anyhow::Result;
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

// Metadata queries intentionally omit content. Render timestamps in UTC regardless
// of the connection's time zone.
const METADATA: &str = "id, name, media_type, size_bytes, status,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at";
const SCOPE: &str = "tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1";

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    page: Page,
) -> Result<PageResult<FileMetadata>> {
    let query = format!(
        "SELECT {METADATA} FROM console_files WHERE {SCOPE}
         ORDER BY console_files.created_at DESC, id DESC LIMIT $2 OFFSET $3"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(i64::from(page.size))
        .bind(page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let count_query = format!("SELECT count(*) FROM console_files WHERE {SCOPE}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_query))
        .bind(organization)
        .fetch_one(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: page.pagination(total as u64),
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
