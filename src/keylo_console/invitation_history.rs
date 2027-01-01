//! 只读取当前用户在选中组织发出的邀请。

use super::organization_pagination::{Page, PageParameters, PageResult};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{Postgres, Transaction};

const STATUSES: &[&str] = &[
    "pending",
    "sent",
    "accepted",
    "invalidated",
    "expired",
    "failed",
];

pub(super) struct Filters {
    page: Page,
    q: Option<String>,
    status: Option<&'static str>,
}

impl Filters {
    /// 拒绝未知和重复参数。搜索使用字面子串。
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        let mut q = None;
        let mut status = None;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "page" | "page_size" => page.set(&key, &value)?,
                "q" if q.is_none() => {
                    if value.is_empty() || value.len() > 254 || value.chars().any(char::is_control)
                    {
                        return Err("q");
                    }
                    q = Some(value.into_owned());
                }
                "status" if status.is_none() => {
                    status = Some(
                        STATUSES
                            .iter()
                            .copied()
                            .find(|s| *s == value)
                            .ok_or("status")?,
                    );
                }
                _ => return Err("query"),
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            status,
        })
    }
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct InvitationView {
    id: String,
    recipient: String,
    status: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

// 已接受、已撤销和发送失败保留历史结果。其余邀请按到期时间判断状态。
const VISIBLE: &str = "WITH visible AS (
    SELECT id, recipient, created_at, expires_at,
      CASE WHEN accepted_at IS NOT NULL THEN 'accepted'
           WHEN revoked_at IS NOT NULL THEN 'invalidated'
           WHEN delivery_status = 'failed' THEN 'failed'
           WHEN expires_at <= CURRENT_TIMESTAMP THEN 'expired'
           ELSE delivery_status END AS status
    FROM console_organization_invitations
    WHERE tenant_id = current_setting('keylo.tenant_id', true)
      AND organization_id = $1 AND created_by = $2
), filtered AS (
    SELECT * FROM visible
    WHERE ($3::text IS NULL OR strpos(lower(recipient), lower($3)) > 0)
      AND ($4::text IS NULL OR status = $4)
)";

/// 调用方须在已设置当前租户的可重复读事务中执行查询。
pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    user: &str,
    filters: &Filters,
) -> Result<PageResult<InvitationView>> {
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{VISIBLE} SELECT count(*) FROM filtered"
    )))
    .bind(organization)
    .bind(user)
    .bind(filters.q.as_deref())
    .bind(filters.status)
    .fetch_one(&mut **tx)
    .await?;
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{VISIBLE} SELECT id, recipient, status, created_at, expires_at FROM filtered
         ORDER BY created_at DESC, id DESC LIMIT $5 OFFSET $6"
    )))
    .bind(organization)
    .bind(user)
    .bind(filters.q.as_deref())
    .bind(filters.status)
    .bind(i64::from(filters.page.size))
    .bind(filters.page.offset())
    .fetch_all(&mut **tx)
    .await?;
    Ok(PageResult {
        items,
        pagination: filters.page.pagination(total as u64),
    })
}

#[cfg(test)]
#[path = "invitation_history_tests.rs"]
mod tests;
