//! Read bounded login statistics from completed Console login attempts.

use super::{
    business_write::{self, BusinessReadAccess, BusinessScope},
    dashboard::{Range, Window},
    routes::{self, RequestId},
};
use crate::state::AppState;
use anyhow::Result;
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;

#[derive(Serialize)]
struct Devices {
    desktop: i64,
    mobile: i64,
    tablet: i64,
    unknown: i64,
}

#[derive(FromRow)]
struct Group {
    is_current: bool,
    attempts: i64,
    successful: i64,
    failed: i64,
    locked: i64,
    unavailable: i64,
    distinct_users: i64,
    desktop: i64,
    mobile: i64,
    tablet: i64,
    unknown: i64,
}

impl Group {
    fn devices(&self) -> Devices {
        Devices {
            desktop: self.desktop,
            mobile: self.mobile,
            tablet: self.tablet,
            unknown: self.unknown,
        }
    }
}

#[derive(Serialize)]
struct PlatformPeriod {
    attempts: i64,
    successful: i64,
    failed: i64,
    locked: i64,
    unavailable: i64,
    success_rate: f64,
    distinct_users: i64,
    devices: Devices,
}

impl From<Group> for PlatformPeriod {
    fn from(row: Group) -> Self {
        Self {
            attempts: row.attempts,
            successful: row.successful,
            failed: row.failed,
            locked: row.locked,
            unavailable: row.unavailable,
            success_rate: row.successful as f64 / row.attempts as f64,
            distinct_users: row.distinct_users,
            devices: row.devices(),
        }
    }
}

#[derive(Serialize)]
struct OrganizationPeriod {
    successful: i64,
    distinct_users: i64,
    devices: Devices,
}

impl From<Group> for OrganizationPeriod {
    fn from(row: Group) -> Self {
        Self {
            successful: row.successful,
            distinct_users: row.distinct_users,
            devices: row.devices(),
        }
    }
}

#[derive(Serialize)]
struct Statistics<'a, P> {
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    range: &'static str,
    basis: &'static str,
    coverage: &'static str,
    observed_at: DateTime<Utc>,
    window_start: DateTime<Utc>,
    previous_start: DateTime<Utc>,
    current: Option<P>,
    previous: Option<P>,
}

/// Query only terminal rows within the two half-open windows. Organization
/// reads include only successful sessions actually attributed to that scope.
async fn grouped(
    access: &mut BusinessReadAccess<'_>,
    org: Option<&str>,
    window: &Window,
) -> Result<Vec<Group>> {
    let scope_filter = if org.is_some() {
        "AND tenant_id = current_setting('keylo.tenant_id', true)
         AND organization_id = $4 AND status = 'success'"
    } else {
        "AND current_setting('keylo.scope', true) = 'global' AND $4::text IS NULL"
    };
    let sql = format!(
        "SELECT finished_at >= $2::timestamptz AS is_current, count(*) AS attempts,
           count(*) FILTER (WHERE status = 'success') AS successful,
           count(*) FILTER (WHERE status = 'failed') AS failed,
           count(*) FILTER (WHERE status = 'locked') AS locked,
           count(*) FILTER (WHERE status = 'unavailable') AS unavailable,
           count(DISTINCT user_id) FILTER (WHERE status = 'success') AS distinct_users,
           count(*) FILTER (WHERE status = 'success' AND device = 'desktop') AS desktop,
           count(*) FILTER (WHERE status = 'success' AND device = 'mobile') AS mobile,
           count(*) FILTER (WHERE status = 'success' AND device = 'tablet') AS tablet,
           count(*) FILTER (WHERE status = 'success' AND device = 'unknown') AS unknown
         FROM console_login_attempts
         WHERE status IN ('success', 'failed', 'locked', 'unavailable')
           AND finished_at >= $1 AND finished_at < $3 {scope_filter}
         GROUP BY 1"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(window.previous_start)
        .bind(window.start)
        .bind(window.end)
        .bind(org)
        .fetch_all(&mut *access.tx)
        .await?)
}

fn statistics<P: From<Group>>(
    org: Option<&str>,
    window: Window,
    rows: Vec<Group>,
) -> Statistics<'_, P> {
    let mut current = None;
    let mut previous = None;
    for row in rows {
        if row.is_current {
            current = Some(P::from(row));
        } else {
            previous = Some(P::from(row));
        }
    }
    Statistics {
        scope: if org.is_some() {
            "organization"
        } else {
            "platform"
        },
        organization_id: org,
        range: window.range.label(),
        basis: "recorded_console_login_attempts",
        coverage: "unknown",
        observed_at: window.end,
        window_start: window.start,
        previous_start: window.previous_start,
        current,
        previous,
    }
}

fn read_failure(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Console login statistics read unavailable");
    routes::unavailable(id)
}

async fn read(
    access: &mut BusinessReadAccess<'_>,
    org: Option<&str>,
    range: Range,
) -> Result<Response> {
    // A failed or slow aggregate must release its transaction and connection.
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut *access.tx)
        .await?;
    let end = sqlx::query_scalar("SELECT transaction_timestamp()")
        .fetch_one(&mut *access.tx)
        .await?;
    let window = Window::new(range, end);
    let rows = grouped(access, org, &window).await?;
    Ok(if org.is_some() {
        Json(statistics::<OrganizationPeriod>(org, window, rows)).into_response()
    } else {
        Json(statistics::<PlatformPeriod>(org, window, rows)).into_response()
    })
}

pub(super) async fn organization(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(org)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        Some("organization.login_statistics.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let range = match Range::parse(query.as_deref()) {
        Ok(range) => range,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match read(&mut access, Some(&org), range).await {
        Ok(view) => view,
        Err(_) => read_failure(&id),
    }
}

pub(super) async fn platform(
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
        Some("platform.login_statistics.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let range = match Range::parse(query.as_deref()) {
        Ok(range) => range,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match read(&mut access, None, range).await {
        Ok(view) => view,
        Err(_) => read_failure(&id),
    }
}
