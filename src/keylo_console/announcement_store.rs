//! Scoped announcement storage and reader-visible pagination.

use super::{
    announcement_input::{AnnouncementStatus, AnnouncementWrite},
    business_write::{BusinessReadAccess, BusinessScope},
    directory_query::DirectoryQuery,
    organization_pagination::{Page, PageResult},
    sessions,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(FromRow)]
pub(super) struct AnnouncementRow {
    pub id: String,
    pub title: String,
    pub body: String,
    pub audience: String,
    pub status: String,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub published_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    pub version: i64,
}

#[derive(Serialize)]
pub(super) struct AnnouncementView<'a> {
    id: &'a str,
    scope: &'static str,
    title: &'a str,
    body: &'a str,
    audience: &'a str,
    status: &'a str,
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    published_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
}

impl AnnouncementRow {
    pub fn view(&self, scope: BusinessScope<'_>) -> AnnouncementView<'_> {
        AnnouncementView {
            id: &self.id,
            scope: scope_name(scope),
            title: &self.title,
            body: &self.body,
            audience: &self.audience,
            status: &self.status,
            starts_at: self.starts_at,
            ends_at: self.ends_at,
            published_at: self.published_at,
            updated_at: self.updated_at,
        }
    }

    pub fn etag(&self, scope: BusinessScope<'_>) -> String {
        let bytes = serde_json::to_vec(&(
            "announcement",
            scope.organization_id(),
            &self.id,
            self.version,
        ))
        .expect("announcement identity serializes");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }
}

pub(super) fn scope_name(scope: BusinessScope<'_>) -> &'static str {
    match scope {
        BusinessScope::Platform => "platform",
        BusinessScope::Organization(_) => "organization",
    }
}

const FIELDS: &str =
    "id, title, body, audience, status, starts_at, ends_at, published_at, updated_at, version";

pub(super) async fn count(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
) -> Result<i64> {
    Ok(match scope {
        BusinessScope::Platform => {
            sqlx::query_scalar("SELECT count(*) FROM console_platform_announcements")
                .fetch_one(&mut **tx)
                .await?
        }
        BusinessScope::Organization(org) => {
            sqlx::query_scalar(
                "SELECT count(*) FROM console_organization_announcements
            WHERE organization_id = $1 AND tenant_id = current_setting('keylo.tenant_id')",
            )
            .bind(org)
            .fetch_one(&mut **tx)
            .await?
        }
    })
}

/// Check the database clock after the caller has acquired the row lock.
pub(super) async fn expired(
    tx: &mut Transaction<'_, Postgres>,
    end: Option<DateTime<Utc>>,
) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT COALESCE($1::timestamptz <= clock_timestamp(), FALSE)")
            .bind(end)
            .fetch_one(&mut **tx)
            .await?,
    )
}

pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    id: &str,
    lock: bool,
) -> Result<Option<AnnouncementRow>> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let row = match scope {
        BusinessScope::Platform => {
            let sql = format!(
                "SELECT {FIELDS} FROM console_platform_announcements WHERE id = $1{suffix}"
            );
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(id)
                .fetch_optional(&mut **tx)
                .await?
        }
        BusinessScope::Organization(org) => {
            let sql = format!("SELECT {FIELDS} FROM console_organization_announcements
                WHERE id = $1 AND organization_id = $2 AND tenant_id = current_setting('keylo.tenant_id'){suffix}");
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(id)
                .bind(org)
                .fetch_optional(&mut **tx)
                .await?
        }
    };
    Ok(row)
}

pub(super) async fn management_list(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    query: &DirectoryQuery,
) -> Result<PageResult<serde_json::Value>> {
    let (table, scope_filter) = match scope {
        BusinessScope::Platform => ("console_platform_announcements", "$1::text IS NULL"),
        BusinessScope::Organization(_) => (
            "console_organization_announcements",
            "organization_id = $1 AND tenant_id = current_setting('keylo.tenant_id')",
        ),
    };
    let from = format!(
        "FROM {table} WHERE {scope_filter}
        AND ($2::text IS NULL OR strpos(lower(title), lower($2)) > 0)
        AND ($3::text IS NULL OR status = $3)"
    );
    let count = format!("SELECT count(*) {from}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(scope.organization_id())
        .bind(query.q.as_deref())
        .bind(query.status)
        .fetch_one(&mut **tx)
        .await?;
    let sql =
        format!("SELECT {FIELDS} {from} ORDER BY updated_at DESC, id DESC LIMIT $4 OFFSET $5");
    let rows: Vec<AnnouncementRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(scope.organization_id())
        .bind(query.q.as_deref())
        .bind(query.status)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items: rows
            .iter()
            .map(|row| serde_json::to_value(row.view(scope)))
            .collect::<std::result::Result<_, _>>()?,
        pagination: query.page.pagination(total as u64),
    })
}

pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    id: &str,
    data: &AnnouncementWrite,
) -> Result<()> {
    match scope {
        BusinessScope::Platform => {
            sqlx::query("INSERT INTO console_platform_announcements (id,title,body,audience,status,starts_at,ends_at) VALUES ($1,$2,$3,$4,'draft',$5,$6)")
            .bind(id).bind(&data.title).bind(&data.body).bind(data.audience.as_str()).bind(data.starts_at).bind(data.ends_at).execute(&mut **tx).await?;
        }
        BusinessScope::Organization(org) => {
            sqlx::query("INSERT INTO console_organization_announcements (id,tenant_id,organization_id,title,body,audience,status,starts_at,ends_at)
            VALUES ($1,current_setting('keylo.tenant_id'),$2,$3,$4,$5,'draft',$6,$7)")
            .bind(id).bind(org).bind(&data.title).bind(&data.body).bind(data.audience.as_str()).bind(data.starts_at).bind(data.ends_at).execute(&mut **tx).await?;
        }
    }
    Ok(())
}

pub(super) async fn replace(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    id: &str,
    data: &AnnouncementWrite,
) -> Result<()> {
    let (table, predicate) = match scope {
        BusinessScope::Platform => ("console_platform_announcements", "$7::text IS NULL"),
        BusinessScope::Organization(_) => (
            "console_organization_announcements",
            "organization_id=$7 AND tenant_id=current_setting('keylo.tenant_id')",
        ),
    };
    let sql = format!("UPDATE {table} SET title=$2, body=$3, audience=$4, starts_at=$5, ends_at=$6, version=version+1, updated_at=clock_timestamp() WHERE id=$1 AND {predicate}");
    let count = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(&data.title)
        .bind(&data.body)
        .bind(data.audience.as_str())
        .bind(data.starts_at)
        .bind(data.ends_at)
        .bind(scope.organization_id())
        .execute(&mut **tx)
        .await?
        .rows_affected();
    anyhow::ensure!(count == 1, "announcement was not updated");
    Ok(())
}

pub(super) async fn set_status(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    id: &str,
    status: AnnouncementStatus,
) -> Result<()> {
    let (table, predicate) = match scope {
        BusinessScope::Platform => ("console_platform_announcements", "$3::text IS NULL"),
        BusinessScope::Organization(_) => (
            "console_organization_announcements",
            "organization_id=$3 AND tenant_id=current_setting('keylo.tenant_id')",
        ),
    };
    let sql = format!("UPDATE {table} SET status=$2, published_at=CASE WHEN $2='published' THEN clock_timestamp()
        WHEN $2='draft' THEN NULL ELSE published_at END, version=version+1, updated_at=clock_timestamp() WHERE id=$1 AND {predicate}");
    let count = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(status.as_str())
        .bind(scope.organization_id())
        .execute(&mut **tx)
        .await?
        .rows_affected();
    anyhow::ensure!(count == 1, "announcement status was not updated");
    if status == AnnouncementStatus::Published {
        super::inbox_publish::record(tx, scope, id).await?;
    }
    Ok(())
}

#[derive(FromRow, Serialize)]
pub(super) struct PublishedAnnouncement {
    id: String,
    scope: String,
    title: String,
    body: String,
    published_at: DateTime<Utc>,
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
}

/// Resolve each audience against permissions for its own scope.
pub(super) async fn reader_managers(
    access: &mut BusinessReadAccess<'_>,
    scope: BusinessScope<'_>,
) -> Result<(bool, bool)> {
    let has = |permission: &str| access.permissions.iter().any(|p| p == permission);
    match scope {
        BusinessScope::Platform => Ok((has("platform.announcements.publish"), false)),
        BusinessScope::Organization(_) => {
            let organization = has("organization.announcements.publish");
            let platform = sessions::platform_permissions(&mut access.tx, &access.session.user_id)
                .await?
                .iter()
                .any(|p| p == "platform.announcements.publish");
            Ok((platform, organization))
        }
    }
}

// The same predicate drives both the count and page. Each scope uses its own
// publishing permission for the managers audience.
const VISIBLE: &str = "WITH visible AS (
    SELECT id, 'platform'::text AS scope, title, body, published_at, starts_at, ends_at
    FROM console_platform_announcements WHERE status = 'published'
      AND (starts_at IS NULL OR starts_at <= CURRENT_TIMESTAMP)
      AND (ends_at IS NULL OR ends_at > CURRENT_TIMESTAMP)
      AND (audience = 'all' OR $2::boolean)
    UNION ALL
    SELECT id, 'organization'::text AS scope, title, body, published_at, starts_at, ends_at
    FROM console_organization_announcements WHERE organization_id = $1
      AND tenant_id = current_setting('keylo.tenant_id', true) AND status = 'published'
      AND (starts_at IS NULL OR starts_at <= CURRENT_TIMESTAMP)
      AND (ends_at IS NULL OR ends_at > CURRENT_TIMESTAMP)
      AND (audience = 'all' OR $3::boolean)
)";

const TITLE_FILTER: &str = "WHERE ($4::text IS NULL OR strpos(lower(title), lower($4)) > 0)";

pub(super) async fn published_list(
    tx: &mut Transaction<'_, Postgres>,
    organization: Option<&str>,
    platform_manager: bool,
    organization_manager: bool,
    query: &DirectoryQuery,
) -> Result<PageResult<PublishedAnnouncement>> {
    set_publisher(tx, platform_manager).await?;
    let count = format!("{VISIBLE} SELECT count(*) FROM visible {TITLE_FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(organization)
        .bind(platform_manager)
        .bind(organization_manager)
        .bind(query.q.as_deref())
        .fetch_one(&mut **tx)
        .await?;
    let items = visible_items(
        tx,
        organization,
        platform_manager,
        organization_manager,
        query.page,
        query.q.as_deref(),
    )
    .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

/// Read only the requested page for workbench use.
pub(super) async fn published_items(
    tx: &mut Transaction<'_, Postgres>,
    organization: Option<&str>,
    platform_manager: bool,
    organization_manager: bool,
    page: Page,
) -> Result<Vec<PublishedAnnouncement>> {
    set_publisher(tx, platform_manager).await?;
    visible_items(
        tx,
        organization,
        platform_manager,
        organization_manager,
        page,
        None,
    )
    .await
}

async fn set_publisher(tx: &mut Transaction<'_, Postgres>, platform_manager: bool) -> Result<()> {
    // Only the verified platform permission can expose the platform managers audience.
    sqlx::query("SELECT set_config('keylo.console_platform_publisher', $1, true)")
        .bind(if platform_manager { "true" } else { "false" })
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn visible_items(
    tx: &mut Transaction<'_, Postgres>,
    organization: Option<&str>,
    platform_manager: bool,
    organization_manager: bool,
    page: Page,
    q: Option<&str>,
) -> Result<Vec<PublishedAnnouncement>> {
    let sql = format!(
        "{VISIBLE} SELECT id, scope, title, body, published_at, starts_at, ends_at
        FROM visible {TITLE_FILTER} ORDER BY published_at DESC, id DESC, scope DESC LIMIT $5 OFFSET $6"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(organization)
        .bind(platform_manager)
        .bind(organization_manager)
        .bind(q)
        .bind(i64::from(page.size))
        .bind(page.offset())
        .fetch_all(&mut **tx)
        .await?)
}
