//! Read platform machine certificate bindings in the current authorization snapshot.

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
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

const PERMISSION: &str = "platform.workload_identities.read";
const FILTER: &str = " FROM machine_certificate_bindings AS binding
    JOIN principals AS principal ON principal.id = binding.principal_id
    WHERE binding.organization_id IS NULL AND binding.tenant_id IS NULL
      AND principal.principal_type IN ('device', 'service')
      AND ($1::text IS NULL OR binding.status = $1)";

/// One row per binding, including historical bindings of the same Principal.
#[derive(FromRow, Serialize)]
pub(super) struct WorkloadIdentityEntry {
    id: String,
    principal_id: String,
    principal_type: String,
    trust_domain: String,
    workload_path: String,
    pub(super) status: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

async fn read_page(
    tx: &mut Transaction<'_, Postgres>,
    page: Page,
    status: Option<&str>,
) -> Result<PageResult<WorkloadIdentityEntry>, sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count = format!("SELECT count(*){FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(status)
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT binding.id, binding.principal_id, principal.principal_type,
         binding.trust_domain, binding.workload_path, binding.status,
         binding.not_before AT TIME ZONE 'UTC' AS not_before,
         binding.not_after AT TIME ZONE 'UTC' AS not_after
         {FILTER} ORDER BY binding.created_at DESC, binding.id DESC LIMIT $2 OFFSET $3"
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
    let (page, status) =
        match Page::parse_with_status(query.as_deref(), &["active", "revoked", "disabled"]) {
            Ok(query) => query,
            Err(field) => return routes::invalid(&id, Some(field)),
        };
    match read_page(&mut access.tx, page, status).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform workload directory unavailable");
            routes::unavailable(&id)
        }
    }
}
