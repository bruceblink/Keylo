//! Read platform trust-domain metadata in the browser authorization snapshot.

use super::{
    business_write::{self, BusinessScope},
    directory_query::DirectoryQuery,
    organization_pagination::PageResult,
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{Extension, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

const PERMISSION: &str = "platform.private_ca.trust_domains.read";
const FILTER: &str = " FROM trust_domains
    WHERE organization_id IS NULL AND tenant_id IS NULL
      AND ($1::text IS NULL OR status = $1)
      AND ($2::text IS NULL OR strpos(lower(name), lower($2)) > 0)";

#[derive(FromRow, Serialize)]
pub(super) struct TrustDomainEntry {
    pub id: String,
    pub name: String,
    pub status: String,
}

async fn read_page(
    tx: &mut Transaction<'_, Postgres>,
    query: &DirectoryQuery,
) -> Result<PageResult<TrustDomainEntry>, sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count = format!("SELECT count(*){FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(query.status)
        .bind(query.q.as_deref())
        .fetch_one(&mut **tx)
        .await?;
    let select = format!("SELECT id, name, status{FILTER} ORDER BY name, id LIMIT $3 OFFSET $4");
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(query.status)
        .bind(query.q.as_deref())
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        Some(PERMISSION),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let query = match DirectoryQuery::parse(query.as_deref(), &["active", "disabled", "retired"]) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match read_page(&mut access.tx, &query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform trust domain directory unavailable");
            routes::unavailable(&id)
        }
    }
}
