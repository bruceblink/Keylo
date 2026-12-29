//! Read platform trust-domain metadata in the browser authorization snapshot.

use super::{
    business_write::{self, BusinessScope},
    organization_pagination::{Page, PageResult},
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
      AND ($1::text IS NULL OR status = $1)";

#[derive(FromRow, Serialize)]
pub(super) struct TrustDomainEntry {
    pub id: String,
    pub name: String,
    pub status: String,
}

async fn read_page(
    tx: &mut Transaction<'_, Postgres>,
    page: Page,
    status: Option<&str>,
) -> Result<PageResult<TrustDomainEntry>, sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count = format!("SELECT count(*){FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(status)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!("SELECT id, name, status{FILTER} ORDER BY name, id LIMIT $2 OFFSET $3");
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(status)
        .bind(i64::from(page.size))
        .bind(page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: page.pagination(total as u64),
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
    let (page, status) =
        match Page::parse_with_status(query.as_deref(), &["active", "disabled", "retired"]) {
            Ok(query) => query,
            Err(field) => return routes::invalid(&id, Some(field)),
        };
    match read_page(&mut access.tx, page, status).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform trust domain directory unavailable");
            routes::unavailable(&id)
        }
    }
}
