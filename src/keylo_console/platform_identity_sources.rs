//! Provide the platform identity-source directory without reading configuration.

use super::{
    business_write::{self, BusinessScope},
    organization_pagination::{Page, PageParameters, PageResult},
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

const PERMISSION: &str = "platform.identity_sources.read";

struct ListQuery {
    page: Page,
    q: Option<String>,
    active: Option<bool>,
}

impl ListQuery {
    fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        let mut q = None;
        let mut active = None;
        for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "page" | "page_size" => page.set(&key, &value)?,
                "q" if q.is_none() => {
                    let trimmed = value.trim();
                    if value.chars().any(char::is_control)
                        || !(1..=128).contains(&trimmed.chars().count())
                    {
                        return Err("q");
                    }
                    q = Some(trimmed.to_owned());
                }
                "status" if active.is_none() => {
                    active = Some(match value.as_ref() {
                        "active" => true,
                        "disabled" => false,
                        _ => return Err("status"),
                    });
                }
                _ => return Err("query"),
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            active,
        })
    }
}

#[derive(FromRow, Serialize)]
pub(super) struct IdentitySourceEntry {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub source_type: String,
    pub active: bool,
}

// strpos treats wildcard characters as literal text.
const FILTER: &str = " FROM identity_sources WHERE organization_id IS NULL
    AND ($1::text IS NULL OR strpos(lower(name), lower($1)) > 0
        OR strpos(lower(display_name), lower($1)) > 0)
    AND ($2::boolean IS NULL OR active = $2)";

async fn read_page(
    tx: &mut Transaction<'_, Postgres>,
    query: ListQuery,
) -> Result<PageResult<IdentitySourceEntry>, sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count = format!("SELECT count(*){FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(query.q.as_deref())
        .bind(query.active)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT id, name, display_name, source_type, active{FILTER} ORDER BY name, id LIMIT $3 OFFSET $4"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(select))
        .bind(query.q.as_deref())
        .bind(query.active)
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
    let query = match ListQuery::parse(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match read_page(&mut access.tx, query).await {
        Ok(page) => Json(page).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform identity source directory unavailable");
            routes::unavailable(&id)
        }
    }
}
