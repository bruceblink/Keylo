use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{NaiveDateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    db::private_ca_renewal_operations as operations, errors::AuthError, models::Claims,
    state::AppState,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertQuery {
    within_seconds: Option<i64>,
    limit: Option<i64>,
    after_not_after: Option<NaiveDateTime>,
    after_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRequest {
    request_id: Uuid,
}

fn database(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".into()))
}

/// List expiry alerts across platform scopes with a bounded, stable cursor.
pub async fn list_alerts(
    State(state): State<AppState>,
    Query(query): Query<AlertQuery>,
) -> Result<Json<Value>, AuthError> {
    let window = query.within_seconds.unwrap_or(86400);
    let limit = query.limit.unwrap_or(100);
    if !(1..=31_536_000).contains(&window)
        || !(1..=1000).contains(&limit)
        || query.after_not_after.is_some() != query.after_id.is_some()
        || query
            .after_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 255 || id.chars().any(char::is_control))
    {
        return Err(AuthError::InvalidRequest(
            "Invalid renewal alert query".into(),
        ));
    }
    let cursor = query.after_not_after.zip(query.after_id.as_deref());
    let mut items = operations::list_renewal_alerts(
        database(&state)?,
        Utc::now().naive_utc(),
        window,
        limit + 1,
        cursor,
    )
    .await
    .map_err(|_| AuthError::DatabaseError("Renewal alert query failed".into()))?;
    let more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next = if more {
        items
            .last()
            .map(|item| json!({"not_after": item.not_after, "id": item.certificate_id}))
    } else {
        None
    };
    Ok(Json(
        json!({"success": true, "data": {"items": items, "next_cursor": next}}),
    ))
}

/// Queue a read-only issuer lookup. Reusing the request ID returns the same task.
pub async fn recover(
    claims: Claims,
    State(state): State<AppState>,
    Path(task_id): Path<String>,
    Json(request): Json<RecoveryRequest>,
) -> Result<Json<Value>, AuthError> {
    if task_id.is_empty() || task_id.len() > 120 || task_id.chars().any(char::is_control) {
        return Err(AuthError::InvalidRequest("Invalid renewal task ID".into()));
    }
    let result = operations::enqueue_renewal_recovery(
        database(&state)?,
        &task_id,
        request.request_id,
        &claims.sub,
    )
    .await
    .map_err(|error| {
        if error.to_string() == "private_ca_renewal_recovery_unavailable" {
            AuthError::Conflict("Renewal has no recoverable signing claim".into())
        } else {
            AuthError::DatabaseError("Renewal recovery could not be queued".into())
        }
    })?;
    Ok(Json(json!({"success": true, "data": result})))
}
