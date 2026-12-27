//! Bounded platform and organization dashboard aggregates from recorded audit events.
use super::{
    approval_expiry::SYSTEM_ACTOR,
    business_write::{self, BusinessReadAccess, BusinessScope},
    organization_routes,
    routes::{self, RequestId},
};
use crate::state::AppState;
use anyhow::{ensure, Result};
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::FromRow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Range {
    Days7,
    Days30,
    Weeks13,
}

impl Range {
    pub(super) fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let raw = query.unwrap_or_default();
        if raw.len() > 128 {
            return Err("query");
        }
        let mut range = None;
        for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
            if key != "range" || range.is_some() {
                return Err("query");
            }
            range = Some(match value.as_ref() {
                "7d" => Self::Days7,
                "30d" => Self::Days30,
                "13w" => Self::Weeks13,
                _ => return Err("range"),
            });
        }
        Ok(range.unwrap_or(Self::Days30))
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Days7 => "7d",
            Self::Days30 => "30d",
            Self::Weeks13 => "13w",
        }
    }

    fn buckets(self) -> usize {
        match self {
            Self::Days7 => 7,
            Self::Days30 => 30,
            Self::Weeks13 => 13,
        }
    }

    fn width(self) -> Duration {
        Duration::days(if self == Self::Weeks13 { 7 } else { 1 })
    }
}

#[derive(Clone, Copy, Default, Serialize)]
struct Counts {
    total: i64,
    success: i64,
    failed: i64,
    denied: i64,
    /// Subset of recorded events emitted by the approval expiry worker.
    system: i64,
}

impl Counts {
    fn add(&mut self, rhs: Self) {
        self.total += rhs.total;
        self.success += rhs.success;
        self.failed += rhs.failed;
        self.denied += rhs.denied;
        self.system += rhs.system;
    }
}

#[derive(FromRow)]
struct Grouped {
    bucket: i64,
    total: i64,
    success: i64,
    failed: i64,
    denied: i64,
    system: i64,
}

impl Grouped {
    fn counts(&self) -> Counts {
        Counts {
            total: self.total,
            success: self.success,
            failed: self.failed,
            denied: self.denied,
            system: self.system,
        }
    }
}

pub(super) struct Window {
    pub(super) range: Range,
    pub(super) start: DateTime<Utc>,
    pub(super) previous_start: DateTime<Utc>,
    pub(super) end: DateTime<Utc>,
}

impl Window {
    pub(super) fn new(range: Range, end: DateTime<Utc>) -> Self {
        let duration = range.width() * range.buckets() as i32;
        let start = end - duration;
        Self {
            range,
            start,
            previous_start: start - duration,
            end,
        }
    }
}

#[derive(Serialize)]
struct Bucket {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    current: Counts,
    previous: Counts,
}

#[derive(Serialize)]
struct Dashboard<'a> {
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    range: &'static str,
    status: &'static str,
    basis: &'static str,
    coverage: &'static str,
    observed_at: DateTime<Utc>,
    window_start: DateTime<Utc>,
    previous_start: DateTime<Utc>,
    current: Counts,
    previous: Counts,
    buckets: Vec<Bucket>,
}

/// Read only platform audit events under the authorized global transaction.
async fn platform_grouped(
    access: &mut BusinessReadAccess<'_>,
    window: &Window,
) -> Result<Vec<Grouped>> {
    Ok(sqlx::query_as(
        "SELECT floor(extract(epoch FROM (occurred_at - $1::timestamptz)) / $3::bigint)::bigint AS bucket,
         count(*) AS total,
         count(*) FILTER (WHERE result='success') AS success,
         count(*) FILTER (WHERE result='failed') AS failed,
         count(*) FILTER (WHERE result='denied') AS denied,
         count(*) FILTER (WHERE actor_id=$4 AND action='approval.expire') AS system
         FROM console_platform_audit_events
         WHERE current_setting('keylo.scope', true) = 'global'
           AND action NOT IN ('inbox.state.replace', 'account.workspace_tabs.replace')
           AND occurred_at >= $1 AND occurred_at < $2
         GROUP BY 1 ORDER BY 1",
    )
    .bind(window.previous_start)
    .bind(window.end)
    .bind(window.range.width().num_seconds())
    .bind(SYSTEM_ACTOR)
    .fetch_all(&mut *access.tx)
    .await?)
}

/// Aggregate the two bounded, contiguous ranges in one tenant-scoped SQL query.
/// Window bounds are bound values; no dynamic filter or raw user SQL is accepted.
async fn grouped(
    access: &mut BusinessReadAccess<'_>,
    org: &str,
    window: &Window,
) -> Result<Vec<Grouped>> {
    Ok(sqlx::query_as(
        "SELECT floor(extract(epoch FROM (occurred_at - $2::timestamptz)) / $4::bigint)::bigint AS bucket,
         count(*) AS total,
         count(*) FILTER (WHERE result='success') AS success,
         count(*) FILTER (WHERE result='failed') AS failed,
         count(*) FILTER (WHERE result='denied') AS denied,
         count(*) FILTER (WHERE actor_id=$5 AND action='approval.expire') AS system
         FROM console_organization_audit_events
         WHERE tenant_id=current_setting('keylo.tenant_id')
           AND organization_id=$1 AND occurred_at >= $2 AND occurred_at < $3
         GROUP BY 1 ORDER BY 1",
    )
    .bind(org)
    .bind(window.previous_start)
    .bind(window.end)
    .bind(window.range.width().num_seconds())
    .bind(SYSTEM_ACTOR)
    .fetch_all(&mut *access.tx)
    .await?)
}

fn assemble(org: Option<&str>, window: Window, rows: Vec<Grouped>) -> Result<Dashboard<'_>> {
    let size = window.range.buckets();
    let mut counts = vec![Counts::default(); size * 2];
    for row in rows {
        let index = usize::try_from(row.bucket)?;
        ensure!(index < counts.len(), "dashboard bucket out of bounds");
        counts[index] = row.counts();
    }
    let mut current = Counts::default();
    let mut previous = Counts::default();
    let mut buckets = Vec::with_capacity(size);
    let width = window.range.width();
    for index in 0..size {
        let start = window.start + width * index as i32;
        let current_count = counts[index + size];
        let previous_count = counts[index];
        current.add(current_count);
        previous.add(previous_count);
        buckets.push(Bucket {
            start,
            end: start + width,
            current: current_count,
            previous: previous_count,
        });
    }
    Ok(Dashboard {
        scope: if org.is_some() {
            "organization"
        } else {
            "platform"
        },
        organization_id: org,
        range: window.range.label(),
        status: "available",
        basis: "recorded_audit_events",
        coverage: "unknown",
        observed_at: window.end,
        window_start: window.start,
        previous_start: window.previous_start,
        current,
        previous,
        buckets,
    })
}

async fn read<'a>(
    access: &mut BusinessReadAccess<'_>,
    org: Option<&'a str>,
    range: Range,
) -> Result<Dashboard<'a>> {
    // The timestamp and data belong to the same already-authorized transaction.
    let end: DateTime<Utc> = sqlx::query_scalar("SELECT transaction_timestamp()")
        .fetch_one(&mut *access.tx)
        .await?;
    let window = Window::new(range, end);
    let rows = match org {
        Some(org) => grouped(access, org, &window).await?,
        None => platform_grouped(access, &window).await?,
    };
    assemble(org, window, rows)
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
        Some("organization.audit.read"),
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
        Ok(view) => Json(view).into_response(),
        Err(_) => organization_routes::database_failure(&id),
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
        Some("platform.audit.read"),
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
        Ok(view) => Json(view).into_response(),
        Err(_) => organization_routes::database_failure(&id),
    }
}
