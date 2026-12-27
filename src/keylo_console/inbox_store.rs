//! Read only messages that remain visible to the current session.

use super::{
    inbox::{PageResult, Query},
    sessions,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

pub(super) struct Access<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub session: sessions::LiveSession,
    platform_manager: bool,
    organization_manager: bool,
}

/// Bind the database's row policy to the verified account and selected organization.
pub(super) async fn authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    write: bool,
) -> Result<Option<Access<'a>>> {
    let mut tx = pool.begin().await?;
    let isolation = if write {
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
    } else {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
    };
    sqlx::query(sqlx::AssertSqlSafe(isolation))
        .execute(&mut *tx)
        .await?;
    crate::db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, write).await? else {
        return Ok(None);
    };
    sqlx::query(
        "SELECT set_config('keylo.inbox_user_id', $1, true),
        set_config('keylo.inbox_organization_id', $2, true),
        set_config('keylo.inbox_tenant_id', $3, true)",
    )
    .bind(&session.user_id)
    .bind(session.organization_id.as_deref().unwrap_or_default())
    .bind(session.tenant_id.as_deref().unwrap_or_default())
    .execute(&mut *tx)
    .await?;
    let platform_manager = sessions::platform_permissions(&mut tx, &session.user_id)
        .await?
        .iter()
        .any(|p| p == "platform.announcements.publish");
    let organization_manager = match session.organization_id.as_deref() {
        Some(org) => sessions::organization_permissions(&mut tx, &session.principal_id, org)
            .await?
            .iter()
            .any(|p| p == "organization.announcements.publish"),
        None => false,
    };
    Ok(Some(Access {
        tx,
        session,
        platform_manager,
        organization_manager,
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Message {
    pub id: String,
    pub scope: String,
    pub title: String,
    pub published_at: DateTime<Utc>,
    pub read_at: Option<DateTime<Utc>>,
    pub starred: bool,
    #[serde(skip)]
    body: String,
    #[serde(skip)]
    version: i64,
    #[serde(skip)]
    publication_version: i64,
}

impl Message {
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&(&self.id, self.version, self.publication_version))
            .expect("inbox identity serializes");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }

    pub fn detail(&self) -> serde_json::Value {
        let mut value = serde_json::to_value(self).expect("inbox message serializes");
        value["body"] = self.body.clone().into();
        value
    }

    pub fn state(&self) -> serde_json::Value {
        serde_json::json!({"id":self.id, "read_at":self.read_at, "starred":self.starred})
    }
}

// Both the source publication and the recipient must still be visible. The version
// prevents a later publication from reactivating a withdrawn message.
const VISIBLE: &str = "WITH visible AS (
    SELECT i.id, 'platform'::text AS scope, a.title, a.body, a.published_at,
           i.read_at, i.starred, i.state_version AS version, i.publication_version
    FROM console_inbox_messages i JOIN console_platform_announcements a
      ON a.id = i.platform_announcement_id AND a.version = i.publication_version
    WHERE i.user_id = $1 AND a.status = 'published'
      AND (a.starts_at IS NULL OR a.starts_at <= CURRENT_TIMESTAMP)
      AND (a.ends_at IS NULL OR a.ends_at > CURRENT_TIMESTAMP)
      AND (a.audience = 'all' OR $4::boolean)
    UNION ALL
    SELECT i.id, 'organization'::text AS scope, a.title, a.body, a.published_at,
           i.read_at, i.starred, i.state_version AS version, i.publication_version
    FROM console_inbox_messages i JOIN console_organization_announcements a
      ON a.id = i.organization_announcement_id AND a.organization_id = i.organization_id
         AND a.tenant_id = i.tenant_id AND a.version = i.publication_version
    WHERE i.user_id = $1 AND i.organization_id = $2 AND i.tenant_id = $3
      AND a.status = 'published'
      AND (a.starts_at IS NULL OR a.starts_at <= CURRENT_TIMESTAMP)
      AND (a.ends_at IS NULL OR a.ends_at > CURRENT_TIMESTAMP)
      AND (a.audience = 'all' OR $5::boolean)
)";

const FILTER: &str = "WHERE ($6::text IS NULL OR strpos(lower(title), lower($6)) > 0
                 OR strpos(lower(body), lower($6)) > 0)
    AND ($7::boolean IS NULL OR (read_at IS NOT NULL) = $7)
    AND ($8::text IS NULL OR scope = $8)
    AND ($9::boolean IS NULL OR starred = $9)";

pub(super) async fn list(access: &mut Access<'_>, query: &Query) -> Result<PageResult<Message>> {
    let counts = format!(
        "{VISIBLE} SELECT (SELECT count(*) FROM visible {FILTER}) AS total,
        (SELECT count(*) FROM visible WHERE read_at IS NULL) AS unread"
    );
    let (total, unread): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(counts))
        .bind(&access.session.user_id)
        .bind(access.session.organization_id.as_deref())
        .bind(access.session.tenant_id.as_deref())
        .bind(access.platform_manager)
        .bind(access.organization_manager)
        .bind(&query.q)
        .bind(query.read)
        .bind(query.scope.map(|scope| scope.value()))
        .bind(query.starred)
        .fetch_one(&mut *access.tx)
        .await?;
    let sql = format!(
        "{VISIBLE} SELECT * FROM visible {FILTER}
        ORDER BY published_at DESC, id DESC LIMIT $10 OFFSET $11"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&access.session.user_id)
        .bind(access.session.organization_id.as_deref())
        .bind(access.session.tenant_id.as_deref())
        .bind(access.platform_manager)
        .bind(access.organization_manager)
        .bind(&query.q)
        .bind(query.read)
        .bind(query.scope.map(|scope| scope.value()))
        .bind(query.starred)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut *access.tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
        unread_count: unread as u64,
    })
}

pub(super) async fn get(access: &mut Access<'_>, id: &str) -> Result<Option<Message>> {
    let sql = format!("{VISIBLE} SELECT * FROM visible WHERE id = $6");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&access.session.user_id)
        .bind(access.session.organization_id.as_deref())
        .bind(access.session.tenant_id.as_deref())
        .bind(access.platform_manager)
        .bind(access.organization_manager)
        .bind(id)
        .fetch_optional(&mut *access.tx)
        .await?)
}

pub(super) async fn update(
    access: &mut Access<'_>,
    id: &str,
    state: &super::inbox::State,
) -> Result<()> {
    let count = sqlx::query(
        "UPDATE console_inbox_messages SET
            read_at = CASE WHEN $3 THEN COALESCE(read_at, clock_timestamp()) ELSE NULL END,
            starred = $4, state_version = state_version + 1
         WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(&access.session.user_id)
    .bind(state.read)
    .bind(state.starred)
    .execute(&mut *access.tx)
    .await?
    .rows_affected();
    anyhow::ensure!(count == 1, "inbox state was not updated");
    Ok(())
}
