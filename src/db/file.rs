use anyhow::{bail, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{PlatformFile, PlatformFileListQuery};

#[derive(sqlx::FromRow)]
struct PlatformFileContentRow {
    id: String,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    sha256: String,
    status: String,
    created_by: Option<String>,
    created_at: chrono::NaiveDateTime,
    deleted_at: Option<chrono::NaiveDateTime>,
    content: Vec<u8>,
}

impl PlatformFileContentRow {
    fn into_parts(self) -> (PlatformFile, Vec<u8>) {
        (
            PlatformFile {
                id: self.id,
                file_name: self.file_name,
                content_type: self.content_type,
                size_bytes: self.size_bytes,
                sha256: self.sha256,
                status: self.status,
                created_by: self.created_by,
                created_at: self.created_at,
                deleted_at: self.deleted_at,
            },
            self.content,
        )
    }
}

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

const SELECT_PLATFORM_FILE: &str = "SELECT id, file_name, content_type, size_bytes, sha256,
       status, created_by, created_at, deleted_at
FROM platform_files";

fn pagination(limit: i64, offset: i64) -> (i64, i64) {
    (limit.clamp(1, 200), offset.max(0))
}

pub async fn list_platform_files(
    pool: &PgPool,
    query: &PlatformFileListQuery,
    limit: i64,
    offset: i64,
) -> Result<(Vec<PlatformFile>, bool)> {
    let (limit, offset) = pagination(limit, offset);
    let mut transaction = global_transaction(pool).await?;
    let sql = format!(
        "{SELECT_PLATFORM_FILE}
         WHERE status = 'active'
           AND ($1::TEXT IS NULL OR file_name ILIKE '%' || $1 || '%')
           AND ($2::TEXT IS NULL OR content_type = $2)
         ORDER BY created_at DESC, id DESC
         LIMIT $3 OFFSET $4"
    );
    let mut rows = sqlx::query_as::<_, PlatformFile>(sqlx::AssertSqlSafe(sql))
        .bind(query.file_name.as_deref())
        .bind(query.content_type.as_deref())
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&mut *transaction)
        .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;
    Ok((rows, has_more))
}

pub async fn get_platform_file(pool: &PgPool, file_id: &str) -> Result<Option<PlatformFile>> {
    let mut transaction = global_transaction(pool).await?;
    let sql = format!(
        "{SELECT_PLATFORM_FILE}
         WHERE id = $1 AND status = 'active'"
    );
    let row = sqlx::query_as::<_, PlatformFile>(sqlx::AssertSqlSafe(sql))
        .bind(file_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn get_platform_file_content(
    pool: &PgPool,
    file_id: &str,
) -> Result<Option<(PlatformFile, Vec<u8>)>> {
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, PlatformFileContentRow>(
        "SELECT id, file_name, content_type, size_bytes, sha256, status,
                created_by, created_at, deleted_at, content
         FROM platform_files
         WHERE id = $1 AND status = 'active'",
    )
    .bind(file_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.map(PlatformFileContentRow::into_parts))
}

pub async fn create_platform_file(
    pool: &PgPool,
    file_name: &str,
    content_type: &str,
    content: &[u8],
    sha256: &str,
    actor: Option<&str>,
) -> Result<PlatformFile> {
    if content.is_empty() {
        bail!("platform_file_content_required");
    }
    let size_bytes =
        i64::try_from(content.len()).map_err(|_| anyhow::anyhow!("platform_file_size_invalid"))?;
    let mut transaction = global_transaction(pool).await?;
    let file_id = Uuid::new_v4().to_string();
    let file = sqlx::query_as::<_, PlatformFile>(
        "INSERT INTO platform_files (
             id, file_name, content_type, size_bytes, sha256, content, created_by
         ) VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, file_name, content_type, size_bytes, sha256, status,
                   created_by, created_at, deleted_at",
    )
    .bind(&file_id)
    .bind(file_name)
    .bind(content_type)
    .bind(size_bytes)
    .bind(sha256)
    .bind(content)
    .bind(actor)
    .fetch_one(&mut *transaction)
    .await?;
    insert_file_audit(&mut transaction, "platform.file.created", actor, &file).await?;
    transaction.commit().await?;
    Ok(file)
}

pub async fn delete_platform_file(
    pool: &PgPool,
    file_id: &str,
    actor: Option<&str>,
) -> Result<Option<PlatformFile>> {
    let mut transaction = global_transaction(pool).await?;
    let file = sqlx::query_as::<_, PlatformFile>(
        "UPDATE platform_files
         SET status = 'deleted', deleted_at = NOW()
         WHERE id = $1 AND status = 'active'
         RETURNING id, file_name, content_type, size_bytes, sha256, status,
                   created_by, created_at, deleted_at",
    )
    .bind(file_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(file) = &file {
        insert_file_audit(&mut transaction, "platform.file.deleted", actor, file).await?;
    }
    transaction.commit().await?;
    Ok(file)
}

async fn insert_file_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: Option<&str>,
    file: &PlatformFile,
) -> Result<()> {
    let detail = format!(
        "file_id={};file_name={};size_bytes={};sha256={}",
        file.id, file.file_name, file.size_bytes, file.sha256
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
