//! Read only catalog fields within the authorized organization transaction.

use super::{application_query::ApplicationQuery, organization_pagination::PageResult};
use anyhow::Result;
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

#[derive(Serialize, FromRow)]
pub(super) struct ApplicationView {
    id: String,
    name: String,
    slug: String,
    kind: String,
    status: String,
}

// strpos treats percent and underscore as literal characters.
const FILTER: &str = "FROM applications WHERE organization_id = $1
    AND ($2::text IS NULL OR strpos(lower(name), lower($2)) > 0
        OR strpos(lower(slug), lower($2)) > 0)
    AND ($3::text IS NULL OR status = $3)";

/// Count and select using the same organization and filters in one snapshot.
pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    query: &ApplicationQuery,
) -> Result<PageResult<ApplicationView>> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {FILTER}")))
        .bind(organization)
        .bind(&query.q)
        .bind(query.status)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT id, name, slug, kind, status {FILTER} ORDER BY name, id LIMIT $4 OFFSET $5"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(organization)
        .bind(&query.q)
        .bind(query.status)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(count as u64),
    })
}
