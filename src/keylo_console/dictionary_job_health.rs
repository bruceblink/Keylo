//! Bounded organization aggregates from dictionary import and export jobs.

use super::{
    business_write::{self, BusinessScope},
    dashboard::{Range, Window},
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
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;

#[derive(FromRow)]
struct Group {
    is_current: bool,
    kind: String,
    status: String,
    error_code: Option<String>,
    count: i64,
}

#[derive(Default, Serialize)]
struct Failures {
    source_changed: i64,
    permission_denied: i64,
    attempts_exhausted: i64,
    invalid_import_file: i64,
}

#[derive(Default, Serialize)]
struct Counts {
    total: i64,
    queued: i64,
    running: i64,
    succeeded: i64,
    failed: i64,
    cancelled: i64,
    success_rate: Option<f64>,
    failure_reasons: Failures,
}

impl Counts {
    fn add(&mut self, status: &str, reason: Option<&str>, count: i64) -> Result<()> {
        ensure!(count > 0, "dictionary job aggregate count is not positive");
        self.total += count;
        match status {
            "queued" => ensure!(
                reason.is_none(),
                "queued dictionary job has a failure reason"
            ),
            "running" => ensure!(
                reason.is_none(),
                "running dictionary job has a failure reason"
            ),
            "succeeded" => {
                ensure!(
                    reason.is_none(),
                    "successful dictionary job has a failure reason"
                );
                self.succeeded += count;
            }
            "failed" => {
                self.failed += count;
                match reason {
                    Some("source_changed") => self.failure_reasons.source_changed += count,
                    Some("permission_denied") => self.failure_reasons.permission_denied += count,
                    Some("attempts_exhausted") => self.failure_reasons.attempts_exhausted += count,
                    Some("invalid_import_file") => {
                        self.failure_reasons.invalid_import_file += count
                    }
                    _ => anyhow::bail!("dictionary job failure reason is unsupported"),
                }
            }
            "cancelled" => ensure!(
                reason.is_none(),
                "cancelled dictionary job has a failure reason"
            ),
            _ => anyhow::bail!("dictionary job status is unsupported"),
        }
        match status {
            "queued" => self.queued += count,
            "running" => self.running += count,
            "cancelled" => self.cancelled += count,
            _ => {}
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        ensure!(
            self.failure_reasons.source_changed
                + self.failure_reasons.permission_denied
                + self.failure_reasons.attempts_exhausted
                + self.failure_reasons.invalid_import_file
                == self.failed,
            "dictionary job failure reasons do not match failures"
        );
        let denominator = self.succeeded + self.failed;
        self.success_rate = if denominator > 0 {
            Some(self.succeeded as f64 / denominator as f64)
        } else {
            None
        };
        ensure!(
            self.total
                == self.queued + self.running + self.succeeded + self.failed + self.cancelled,
            "dictionary job status counts do not match total"
        );
        Ok(())
    }
}

#[derive(Serialize)]
struct Period {
    import: Counts,
    export: Counts,
}

impl Period {
    fn new() -> Self {
        Self {
            import: Counts::default(),
            export: Counts::default(),
        }
    }

    fn add(&mut self, row: Group) -> Result<()> {
        let counts = match row.kind.as_str() {
            "dictionary_csv_import" => &mut self.import,
            "dictionary_csv_export" => &mut self.export,
            _ => anyhow::bail!("dictionary job kind is unsupported"),
        };
        counts.add(&row.status, row.error_code.as_deref(), row.count)
    }

    fn finish(&mut self) -> Result<()> {
        self.import.finish()?;
        self.export.finish()
    }
}

#[derive(Serialize)]
struct Health<'a> {
    scope: &'static str,
    organization_id: &'a str,
    range: &'static str,
    basis: &'static str,
    coverage: &'static str,
    observed_at: DateTime<Utc>,
    window_start: DateTime<Utc>,
    previous_start: DateTime<Utc>,
    current: Option<Period>,
    previous: Option<Period>,
}

/// Read grouped state for jobs created in the two half-open UTC windows.
async fn grouped(
    access: &mut business_write::BusinessReadAccess<'_>,
    org: &str,
    window: &Window,
) -> Result<Vec<Group>> {
    Ok(sqlx::query_as(
        "SELECT created_at >= $2::timestamptz AS is_current, kind, status, error_code, count(*) AS count
         FROM console_dictionary_jobs
         WHERE tenant_id = current_setting('keylo.tenant_id', true)
           AND organization_id = $4
           AND created_at >= $1 AND created_at < $3
         GROUP BY 1, kind, status, error_code",
    )
    .bind(window.previous_start)
    .bind(window.start)
    .bind(window.end)
    .bind(org)
    .fetch_all(&mut *access.tx)
    .await?)
}

fn health(org: &str, window: Window, rows: Vec<Group>) -> Result<Health<'_>> {
    let mut current = None;
    let mut previous = None;
    for row in rows {
        let period = if row.is_current {
            current.get_or_insert_with(Period::new)
        } else {
            previous.get_or_insert_with(Period::new)
        };
        period.add(row)?;
    }
    if let Some(period) = current.as_mut() {
        period.finish()?;
    }
    if let Some(period) = previous.as_mut() {
        period.finish()?;
    }
    Ok(Health {
        scope: "organization",
        organization_id: org,
        range: window.range.label(),
        basis: "recorded_dictionary_jobs",
        coverage: "unknown",
        observed_at: window.end,
        window_start: window.start,
        previous_start: window.previous_start,
        current,
        previous,
    })
}

fn unavailable(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Console dictionary job health read unavailable");
    routes::unavailable(id)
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
        Some("organization.dictionary_job_statistics.read"),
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
    let result = async {
        sqlx::query("SET LOCAL statement_timeout = '3s'")
            .execute(&mut *access.tx)
            .await?;
        let observed_at: DateTime<Utc> = sqlx::query_scalar("SELECT transaction_timestamp()")
            .fetch_one(&mut *access.tx)
            .await?;
        let window = Window::new(range, observed_at);
        let rows = grouped(&mut access, &org, &window).await?;
        health(&org, window, rows)
    }
    .await;
    match result {
        Ok(view) => Json(view).into_response(),
        Err(_) => unavailable(&id),
    }
}

#[cfg(test)]
mod tests {
    use super::Counts;

    #[test]
    fn success_rate_uses_only_completed_jobs() {
        let mut counts = Counts::default();
        counts.add("queued", None, 2).unwrap();
        counts.finish().unwrap();
        assert_eq!(counts.success_rate, None);

        counts.add("succeeded", None, 3).unwrap();
        counts.add("failed", Some("source_changed"), 1).unwrap();
        counts.finish().unwrap();
        assert_eq!(counts.success_rate, Some(0.75));
    }
}
