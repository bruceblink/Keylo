//! Read platform machine certificate bindings in the current authorization snapshot.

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
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

const PERMISSION: &str = "platform.workload_identities.read";
const FILTER: &str = " FROM machine_certificate_bindings AS binding
    JOIN principals AS principal ON principal.id = binding.principal_id
    WHERE binding.organization_id IS NULL AND binding.tenant_id IS NULL
      AND principal.principal_type IN ('device', 'service')
      AND ($1::text IS NULL OR binding.status = $1)
      AND ($2::text IS NULL OR strpos(lower(binding.id), lower($2)) > 0
        OR strpos(lower(binding.principal_id), lower($2)) > 0
        OR strpos(lower(principal.display_name), lower($2)) > 0
        OR strpos(lower(binding.trust_domain), lower($2)) > 0
        OR strpos(lower(binding.workload_path), lower($2)) > 0)";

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
    query: &DirectoryQuery,
) -> Result<PageResult<WorkloadIdentityEntry>, sqlx::Error> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    let count = format!("SELECT count(*){FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(query.status)
        .bind(query.q.as_deref())
        .fetch_one(&mut **tx)
        .await?;
    let select = format!(
        "SELECT binding.id, binding.principal_id, principal.principal_type,
         binding.trust_domain, binding.workload_path, binding.status,
         binding.not_before AT TIME ZONE 'UTC' AS not_before,
         binding.not_after AT TIME ZONE 'UTC' AS not_after
         {FILTER} ORDER BY binding.created_at DESC, binding.id DESC LIMIT $3 OFFSET $4"
    );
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
    let query = match DirectoryQuery::parse(query.as_deref(), &["active", "revoked", "disabled"]) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match read_page(&mut access.tx, &query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform workload directory unavailable");
            routes::unavailable(&id)
        }
    }
}
