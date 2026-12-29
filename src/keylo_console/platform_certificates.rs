//! Read the platform's issued certificate metadata in the browser authorization snapshot.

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
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

const PERMISSION: &str = "platform.private_ca.certificates.read";
const FILTER: &str = " FROM issued_certificates AS certificate
    JOIN trust_domains AS domain ON domain.id = certificate.trust_domain_id
    WHERE certificate.organization_id IS NULL AND certificate.tenant_id IS NULL
      AND domain.organization_id IS NULL AND domain.tenant_id IS NULL
      AND ($1::text IS NULL OR certificate.status = $1)";

#[derive(FromRow, Serialize)]
struct CertificateEntry {
    id: String,
    serial_number: String,
    subject: String,
    trust_domain: String,
    status: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

fn parse_query(raw: Option<&str>) -> Result<(Page, Option<&'static str>), &'static str> {
    let mut page = PageParameters::default();
    let mut status = None;
    for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "page" | "page_size" => page.set(&key, &value)?,
            "status" if status.is_none() => {
                status = Some(match value.as_ref() {
                    "issued" => "issued",
                    "revoked" => "revoked",
                    "expired" => "expired",
                    "superseded" => "superseded",
                    _ => return Err("status"),
                });
            }
            _ => return Err("query"),
        }
    }
    Ok((page.finish(), status))
}

async fn read_page(
    tx: &mut Transaction<'_, Postgres>,
    page: Page,
    status: Option<&str>,
) -> Result<PageResult<CertificateEntry>, sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count = format!("SELECT count(*){FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(status)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT certificate.id, serial_number, subject, domain.name AS trust_domain, certificate.status,
            not_before AT TIME ZONE 'UTC' AS not_before, not_after AT TIME ZONE 'UTC' AS not_after
         {FILTER} ORDER BY certificate.created_at DESC, certificate.id DESC LIMIT $2 OFFSET $3"
    );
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
    let (page, status) = match parse_query(query.as_deref()) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match read_page(&mut access.tx, page, status).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform certificate directory unavailable");
            routes::unavailable(&id)
        }
    }
}
