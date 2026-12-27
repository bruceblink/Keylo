//! Current health observations from authorized data and bounded dependency probes.

use super::{
    business_write::{self, BusinessReadAccess, BusinessScope},
    organization_routes, organization_store,
    routes::{self, RequestId},
};
use crate::{handlers::redis_readiness, state::AppState};
use anyhow::Result;
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Serialize)]
struct MemberHealth {
    active: i64,
    total: i64,
    activation_rate: Option<f64>,
}

impl MemberHealth {
    fn from_counts(active: i64, total: i64) -> Self {
        Self {
            active,
            total,
            activation_rate: (total > 0).then(|| active as f64 / total as f64),
        }
    }
}

#[derive(Serialize)]
struct OrganizationHealth<'a> {
    scope: &'static str,
    organization_id: &'a str,
    observed_at: DateTime<Utc>,
    members: MemberHealth,
    notification_reach: &'static str,
    webhook_delivery: &'static str,
}

#[derive(Serialize)]
struct PlatformHealth {
    scope: &'static str,
    observed_at: DateTime<Utc>,
    database: &'static str,
    cache: &'static str,
    notification_reach: &'static str,
    webhook_delivery: &'static str,
}

/// Use the authorized transaction for both the observation time and member counts.
async fn observation_time(access: &mut BusinessReadAccess<'_>) -> Result<DateTime<Utc>> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut *access.tx)
        .await?;
    Ok(sqlx::query_scalar("SELECT transaction_timestamp()")
        .fetch_one(&mut *access.tx)
        .await?)
}

async fn organization_health<'a>(
    access: &mut BusinessReadAccess<'_>,
    org: &'a str,
) -> Result<OrganizationHealth<'a>> {
    let observed_at = observation_time(access).await?;
    let (active, total) = organization_store::member_activation_counts(&mut access.tx, org).await?;
    Ok(OrganizationHealth {
        scope: "organization",
        organization_id: org,
        observed_at,
        members: MemberHealth::from_counts(active, total),
        notification_reach: "unavailable",
        webhook_delivery: "unavailable",
    })
}

async fn cache_state(state: &AppState) -> &'static str {
    match (&state.config.redis_url, &state.redis_client) {
        (None, _) => "disabled",
        (Some(_), Some(client)) if redis_readiness(client).await.is_ok() => "ready",
        _ => "not_ready",
    }
}

fn unavailable(id: &RequestId) -> Response {
    tracing::warn!(request_id = %id.0, "Console health observation unavailable");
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
        Some("organization.members.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match organization_health(&mut access, &org).await {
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
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let observed_at = match observation_time(&mut access).await {
        Ok(time) => time,
        Err(_) => return unavailable(&id),
    };
    drop(access);
    let cache = cache_state(&state).await;
    Json(PlatformHealth {
        scope: "platform",
        observed_at,
        database: "ready",
        cache,
        notification_reach: "unavailable",
        webhook_delivery: "unavailable",
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::MemberHealth;

    #[test]
    fn activation_rate_distinguishes_empty_and_disabled_members() {
        assert_eq!(MemberHealth::from_counts(0, 0).activation_rate, None);
        assert_eq!(MemberHealth::from_counts(0, 2).activation_rate, Some(0.0));
        assert_eq!(MemberHealth::from_counts(3, 4).activation_rate, Some(0.75));
        assert_eq!(MemberHealth::from_counts(2, 2).activation_rate, Some(1.0));
    }
}
