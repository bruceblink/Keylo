use anyhow::{bail, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    is_valid_notice_status, CreateNoticeRequest, Notice, NoticeListQuery, PublishNoticeRequest,
    UpdateNoticeRequest, UserNotification, UserNotificationListQuery, NOTICE_STATUS_ARCHIVED,
    NOTICE_STATUS_DRAFT, NOTICE_STATUS_PUBLISHED,
};

const MAX_NOTICE_TITLE_BYTES: usize = 255;
const MAX_NOTICE_CONTENT_BYTES: usize = 1_000_000;

async fn global_transaction(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

async fn user_transaction<'a>(
    pool: &'a PgPool,
    user_id: &str,
) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_user_scope(&mut transaction, user_id).await?;
    Ok(transaction)
}

fn required_text(field: &str, value: &str, max_bytes: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field}_required");
    }
    if value.len() > max_bytes {
        bail!("{field}_too_long");
    }
    if value.chars().any(char::is_control) {
        bail!("{field}_contains_control_character");
    }
    Ok(value.to_owned())
}

fn parse_publish_at(value: Option<&str>) -> Result<Option<NaiveDateTime>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        bail!("notice_publish_at_invalid");
    }
    if let Ok(value) = DateTime::parse_from_rfc3339(value) {
        return Ok(Some(value.with_timezone(&Utc).naive_utc()));
    }
    NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S")
        .map(Some)
        .map_err(|_| anyhow::anyhow!("notice_publish_at_invalid"))
}

fn actor_value(actor: Option<&str>) -> Option<String> {
    actor
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

async fn insert_notice_audit(
    transaction: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor: Option<&str>,
    notice: &Notice,
) -> Result<()> {
    // Keep the audit detail bounded and free of the announcement body.  The
    // body is user-visible content, but excluding it avoids duplicating large
    // payloads in the audit stream.
    let detail = format!(
        "notice_id={};status={};version={}",
        notice.id, notice.status, notice.version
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

fn list_limit_offset(limit: i64, offset: i64) -> (i64, i64) {
    (limit.clamp(1, 200), offset.max(0))
}

pub async fn list_notices_for_platform(
    pool: &PgPool,
    query: &NoticeListQuery,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Notice>, bool)> {
    let (limit, offset) = list_limit_offset(limit, offset);
    let mut transaction = global_transaction(pool).await?;
    let mut rows = sqlx::query_as::<_, Notice>(
        "SELECT id, title, content, status, publish_at, created_by, updated_by,
                created_at, updated_at, version, deleted_at
         FROM notices
         WHERE ($1::TEXT IS NULL OR title ILIKE '%' || $1 || '%')
           AND ($2::TEXT IS NULL OR status = $2)
           AND ($3::BOOLEAN OR deleted_at IS NULL)
         ORDER BY COALESCE(publish_at, created_at) DESC, id
         LIMIT $4 OFFSET $5",
    )
    .bind(query.title.as_deref())
    .bind(query.status.as_deref())
    .bind(query.include_deleted.unwrap_or(false))
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;
    Ok((rows, has_more))
}

pub async fn get_notice_for_platform(pool: &PgPool, notice_id: &str) -> Result<Option<Notice>> {
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, Notice>(
        "SELECT id, title, content, status, publish_at, created_by, updated_by,
                created_at, updated_at, version, deleted_at
         FROM notices
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(notice_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn create_notice_for_platform_with_actor(
    pool: &PgPool,
    request: &CreateNoticeRequest,
    actor: Option<&str>,
) -> Result<Notice> {
    let title = required_text("notice_title", &request.title, MAX_NOTICE_TITLE_BYTES)?;
    let content = required_text("notice_content", &request.content, MAX_NOTICE_CONTENT_BYTES)?;
    let publish_at = parse_publish_at(request.publish_at.as_deref())?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let notice = sqlx::query_as::<_, Notice>(
        "INSERT INTO notices
            (id, title, content, status, publish_at, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $6)
         RETURNING id, title, content, status, publish_at, created_by, updated_by,
                   created_at, updated_at, version, deleted_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(title)
    .bind(content)
    .bind(NOTICE_STATUS_DRAFT)
    .bind(publish_at)
    .bind(actor.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    insert_notice_audit(
        &mut transaction,
        "notice.created",
        actor.as_deref(),
        &notice,
    )
    .await?;
    transaction.commit().await?;
    Ok(notice)
}

pub async fn update_notice_for_platform_with_actor(
    pool: &PgPool,
    notice_id: &str,
    request: &UpdateNoticeRequest,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let title = request
        .title
        .as_deref()
        .map(|value| required_text("notice_title", value, MAX_NOTICE_TITLE_BYTES))
        .transpose()?;
    let content = request
        .content
        .as_deref()
        .map(|value| required_text("notice_content", value, MAX_NOTICE_CONTENT_BYTES))
        .transpose()?;
    let publish_at = match request.publish_at.as_ref() {
        Some(Some(value)) => parse_publish_at(Some(value))?,
        Some(None) => None,
        None => {
            return update_notice_without_publish_at(
                pool, &notice_id, request, title, content, actor,
            )
            .await
        }
    };
    update_notice_values(
        pool,
        &notice_id,
        request,
        title,
        content,
        Some(publish_at),
        actor,
    )
    .await
}

async fn update_notice_without_publish_at(
    pool: &PgPool,
    notice_id: &str,
    request: &UpdateNoticeRequest,
    title: Option<String>,
    content: Option<String>,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    update_notice_values(pool, notice_id, request, title, content, None, actor).await
}

async fn update_notice_values(
    pool: &PgPool,
    notice_id: &str,
    request: &UpdateNoticeRequest,
    title: Option<String>,
    content: Option<String>,
    publish_at: Option<Option<NaiveDateTime>>,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let current = sqlx::query_as::<_, Notice>(
        "SELECT id, title, content, status, publish_at, created_by, updated_by,
                created_at, updated_at, version, deleted_at
         FROM notices
         WHERE id = $1 AND deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(notice_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if current.status == NOTICE_STATUS_ARCHIVED {
        bail!("notice_archived");
    }
    if let Some(expected_version) = request.expected_version {
        if expected_version != current.version {
            bail!("notice_version_conflict");
        }
    }
    let title = title.unwrap_or(current.title);
    let content = content.unwrap_or(current.content);
    let publish_at = publish_at.unwrap_or(current.publish_at);
    let notice = sqlx::query_as::<_, Notice>(
        "UPDATE notices
         SET title = $2, content = $3, publish_at = $4, updated_by = $5,
             updated_at = NOW(), version = version + 1
         WHERE id = $1
         RETURNING id, title, content, status, publish_at, created_by, updated_by,
                   created_at, updated_at, version, deleted_at",
    )
    .bind(notice_id)
    .bind(title)
    .bind(content)
    .bind(publish_at)
    .bind(actor.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    insert_notice_audit(
        &mut transaction,
        "notice.updated",
        actor.as_deref(),
        &notice,
    )
    .await?;
    transaction.commit().await?;
    Ok(Some(notice))
}

pub async fn publish_notice_for_platform_with_actor(
    pool: &PgPool,
    notice_id: &str,
    request: &PublishNoticeRequest,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let requested_publish_at = parse_publish_at(request.publish_at.as_deref())?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let current = sqlx::query_as::<_, Notice>(
        "SELECT id, title, content, status, publish_at, created_by, updated_by,
                created_at, updated_at, version, deleted_at
         FROM notices
         WHERE id = $1 AND deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(&notice_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        transaction.commit().await?;
        return Ok(None);
    };
    if current.status != NOTICE_STATUS_DRAFT {
        bail!("notice_publish_requires_draft");
    }
    if let Some(expected_version) = request.expected_version {
        if expected_version != current.version {
            bail!("notice_version_conflict");
        }
    }
    let publish_at = requested_publish_at.unwrap_or_else(|| Utc::now().naive_utc());
    let notice = sqlx::query_as::<_, Notice>(
        "UPDATE notices
         SET status = $2, publish_at = $3, updated_by = $4,
             updated_at = NOW(), version = version + 1
         WHERE id = $1
         RETURNING id, title, content, status, publish_at, created_by, updated_by,
                   created_at, updated_at, version, deleted_at",
    )
    .bind(&notice_id)
    .bind(NOTICE_STATUS_PUBLISHED)
    .bind(publish_at)
    .bind(actor.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO user_notifications (notice_id, user_id)
         SELECT $1, user_account.id
         FROM users AS user_account
         WHERE user_account.active = TRUE
         ON CONFLICT (notice_id, user_id) DO NOTHING",
    )
    .bind(&notice.id)
    .execute(&mut *transaction)
    .await?;
    insert_notice_audit(
        &mut transaction,
        "notice.published",
        actor.as_deref(),
        &notice,
    )
    .await?;
    transaction.commit().await?;
    Ok(Some(notice))
}

pub async fn archive_notice_for_platform_with_actor(
    pool: &PgPool,
    notice_id: &str,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    change_notice_status(
        pool,
        notice_id,
        NOTICE_STATUS_ARCHIVED,
        "notice.archived",
        actor,
    )
    .await
}

async fn change_notice_status(
    pool: &PgPool,
    notice_id: &str,
    status: &str,
    event_type: &str,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    if !is_valid_notice_status(status) {
        bail!("notice_status_invalid");
    }
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, Notice>(
        "UPDATE notices
         SET status = $2, updated_by = $3, updated_at = NOW(), version = version + 1
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING id, title, content, status, publish_at, created_by, updated_by,
                   created_at, updated_at, version, deleted_at",
    )
    .bind(notice_id)
    .bind(status)
    .bind(actor.as_deref())
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(notice) = &row {
        insert_notice_audit(&mut transaction, event_type, actor.as_deref(), notice).await?;
    }
    transaction.commit().await?;
    Ok(row)
}

pub async fn delete_notice_for_platform_with_actor(
    pool: &PgPool,
    notice_id: &str,
    actor: Option<&str>,
) -> Result<Option<Notice>> {
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let actor = actor_value(actor);
    let mut transaction = global_transaction(pool).await?;
    let row = sqlx::query_as::<_, Notice>(
        "UPDATE notices
         SET status = $2, deleted_at = NOW(), updated_by = $3,
             updated_at = NOW(), version = version + 1
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING id, title, content, status, publish_at, created_by, updated_by,
                   created_at, updated_at, version, deleted_at",
    )
    .bind(notice_id)
    .bind(NOTICE_STATUS_ARCHIVED)
    .bind(actor.as_deref())
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(notice) = &row {
        insert_notice_audit(&mut transaction, "notice.deleted", actor.as_deref(), notice).await?;
    }
    transaction.commit().await?;
    Ok(row)
}

pub async fn list_user_notifications(
    pool: &PgPool,
    user_id: &str,
    query: &UserNotificationListQuery,
    limit: i64,
    offset: i64,
) -> Result<(Vec<UserNotification>, bool)> {
    let (limit, offset) = list_limit_offset(limit, offset);
    let mut transaction = user_transaction(pool, user_id).await?;
    let mut rows = sqlx::query_as::<_, UserNotification>(
        "SELECT notification.notice_id, notification.user_id,
                notice.title, notice.content, notice.status, notice.publish_at,
                notification.read_at, notification.created_at
         FROM user_notifications AS notification
         INNER JOIN notices AS notice ON notice.id = notification.notice_id
         WHERE notification.user_id = $1
           AND notice.status = 'published'
           AND notice.deleted_at IS NULL
           AND ($2::BOOLEAN IS NULL OR ($2 = TRUE AND notification.read_at IS NULL))
         ORDER BY COALESCE(notice.publish_at, notice.created_at) DESC,
                  notification.notice_id
         LIMIT $3 OFFSET $4",
    )
    .bind(user_id)
    .bind(query.unread_only)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    transaction.commit().await?;
    Ok((rows, has_more))
}

pub async fn get_user_notification(
    pool: &PgPool,
    user_id: &str,
    notice_id: &str,
) -> Result<Option<UserNotification>> {
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let mut transaction = user_transaction(pool, user_id).await?;
    let row = sqlx::query_as::<_, UserNotification>(
        "SELECT notification.notice_id, notification.user_id,
                notice.title, notice.content, notice.status, notice.publish_at,
                notification.read_at, notification.created_at
         FROM user_notifications AS notification
         INNER JOIN notices AS notice ON notice.id = notification.notice_id
         WHERE notification.user_id = $1 AND notification.notice_id = $2
           AND notice.status = 'published' AND notice.deleted_at IS NULL",
    )
    .bind(user_id)
    .bind(notice_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn mark_user_notification_read(
    pool: &PgPool,
    user_id: &str,
    notice_id: &str,
) -> Result<Option<UserNotification>> {
    let notice_id = required_text("notice_id", notice_id, 255)?;
    let mut transaction = user_transaction(pool, user_id).await?;
    let row = sqlx::query_as::<_, UserNotification>(
        "UPDATE user_notifications AS notification
         SET read_at = COALESCE(notification.read_at, NOW())
         FROM notices AS notice
         WHERE notification.notice_id = $1 AND notification.user_id = $2
           AND notice.id = notification.notice_id
           AND notice.status = 'published' AND notice.deleted_at IS NULL
         RETURNING notification.notice_id, notification.user_id,
                   notice.title, notice.content, notice.status, notice.publish_at,
                   notification.read_at, notification.created_at",
    )
    .bind(notice_id)
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row)
}
