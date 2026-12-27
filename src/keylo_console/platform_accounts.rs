//! Read the global human account directory directly from users.

use super::{account_query::AccountQuery, organization_pagination::PageResult};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

#[derive(FromRow, Serialize)]
pub(super) struct PlatformAccount {
    id: String,
    name: String,
    user_class: String,
    status: String,
}

// strpos treats SQL wildcard characters as literal input.
const FILTER: &str =
    " WHERE ($1::text IS NULL OR id = $1 OR strpos(lower(username), lower($1)) > 0)
    AND ($2::text IS NULL OR active = ($2 = 'active'))
    AND ($3::text IS NULL OR user_class = $3)";
const SELECT: &str = "SELECT id, username AS name, user_class,
    CASE WHEN active THEN 'active' ELSE 'disabled' END AS status FROM users";

async fn set_read_timeout(tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    query: AccountQuery,
) -> Result<PageResult<PlatformAccount>, sqlx::Error> {
    set_read_timeout(tx).await?;
    let count = format!("SELECT count(*) FROM users{FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(query.q.as_deref())
        .bind(query.status)
        .bind(query.user_class)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!("{SELECT}{FILTER} ORDER BY username, id LIMIT $4 OFFSET $5");
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(query.q.as_deref())
        .bind(query.status)
        .bind(query.user_class)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

pub(super) async fn get(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<Option<PlatformAccount>, sqlx::Error> {
    set_read_timeout(tx).await?;
    let select = format!("{SELECT} WHERE id = $1");
    sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
}
