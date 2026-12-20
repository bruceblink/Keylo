//! Administrator monitoring and business-audit read APIs.
//!
//! The endpoints in this module expose only bounded, redacted operational data.
//! Every database read selects an explicit Global or verified Tenant scope before
//! touching the RLS protected audit tables.

use crate::errors::AuthError;
use crate::models::Claims;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::Json;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use std::collections::BTreeMap;

const MAX_PAGE_SIZE: i64 = 200;
const SENSITIVE_AUDIT_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "client_secret",
    "api_key",
    "password",
    "recovery_code",
    "totp_code",
    "verifier",
];

#[derive(Debug, Deserialize, Default)]
pub struct MonitoringAuditQuery {
    pub event_type: Option<String>,
    pub actor: Option<String>,
    pub organization_id: Option<String>,
    pub from: Option<String>,
    pub until: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// List redacted business audit events with bounded pagination and filters.
pub async fn admin_business_audit_logs(
    State(state): State<AppState>,
    claims: Claims,
    Query(query): Query<MonitoringAuditQuery>,
) -> Result<Json<Value>, AuthError> {
    require_audit_read_scope(&claims)?;
    let limit = query.limit.unwrap_or(50).clamp(1, MAX_PAGE_SIZE);
    let offset = query.offset.unwrap_or(0).max(0);
    let from = parse_timestamp(query.from.as_deref(), "from")?;
    let until = parse_timestamp(query.until.as_deref(), "until")?;
    if from.zip(until).is_some_and(|(start, end)| start > end) {
        return Err(AuthError::InvalidRequest(
            "from must not be later than until".to_string(),
        ));
    }

    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let mut transaction = begin_monitoring_scope(db, &claims, query.organization_id.as_deref())
        .await
        .map_err(|_| AuthError::Forbidden)?;
    let rows = sqlx::query(
        "SELECT id, event_type, actor, detail, created_at
         FROM audit_logs
         WHERE ($1::text IS NULL OR event_type = $1)
           AND ($2::text IS NULL OR actor = $2)
           AND ($3::timestamp IS NULL OR created_at >= $3)
           AND ($4::timestamp IS NULL OR created_at <= $4)
           AND ($5::text IS NULL OR tenant_id = (
                SELECT tenant_id FROM organizations WHERE id = $5
           ))
         ORDER BY created_at DESC, id DESC
         LIMIT $6 OFFSET $7",
    )
    .bind(query.event_type.as_deref())
    .bind(query.actor.as_deref())
    .bind(from.map(|value| value.naive_utc()))
    .bind(until.map(|value| value.naive_utc()))
    .bind(query.organization_id.as_deref())
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| AuthError::DatabaseError("Failed to query business audit logs".to_string()))?;

    let has_more = rows.len() > limit as usize;
    let data = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| {
            json!({
                "id": row.get::<String, _>("id"),
                "event_type": row.get::<String, _>("event_type"),
                "actor": row.get::<Option<String>, _>("actor"),
                "detail": redact_audit_detail(row.get::<Option<String>, _>("detail")),
                "created_at": row.get::<NaiveDateTime, _>("created_at"),
            })
        })
        .collect::<Vec<_>>();
    transaction
        .commit()
        .await
        .map_err(|_| AuthError::DatabaseError("Failed to complete audit log query".to_string()))?;

    Ok(Json(json!({
        "success": true,
        "data": data,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": has_more.then_some(offset + limit),
        }
    })))
}

/// Return a fixed-cardinality runtime and database summary for administrators.
pub async fn admin_monitoring_summary(
    State(state): State<AppState>,
    claims: Claims,
) -> Result<Json<Value>, AuthError> {
    require_audit_read_scope(&claims)?;
    let db = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))?;
    let mut transaction = begin_monitoring_scope(db, &claims, None)
        .await
        .map_err(|_| AuthError::Forbidden)?;
    let audit_events_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE created_at >= NOW() - INTERVAL '24 hours'",
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AuthError::DatabaseError("Failed to count audit events".to_string()))?;
    let authorization_events_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM authorization_audit_logs
         WHERE created_at >= NOW() - INTERVAL '24 hours'",
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| {
        AuthError::DatabaseError("Failed to count authorization audit events".to_string())
    })?;
    transaction.commit().await.map_err(|_| {
        AuthError::DatabaseError("Failed to complete monitoring summary".to_string())
    })?;

    Ok(Json(json!({
        "success": true,
        "generated_at": Utc::now(),
        "scope": if claims.organization_id.is_some() { "tenant" } else { "global" },
        "database": {
            "configured": true,
            "audit_events_24h": audit_events_24h,
            "authorization_events_24h": authorization_events_24h,
        },
        "runtime_metrics": runtime_metric_snapshot(&state.runtime_metrics.prometheus_text()),
    })))
}

fn require_audit_read_scope(claims: &Claims) -> Result<(), AuthError> {
    if claims.token_type != "access" || !claims.has_scope("admin") {
        return Err(AuthError::Forbidden);
    }
    Ok(())
}

async fn begin_monitoring_scope<'a>(
    db: &'a sqlx::PgPool,
    claims: &Claims,
    requested_organization_id: Option<&str>,
) -> Result<Transaction<'a, Postgres>, sqlx::Error> {
    if let (Some(claim_organization), Some(requested)) =
        (claims.organization_id.as_deref(), requested_organization_id)
    {
        if claim_organization != requested {
            return Err(sqlx::Error::Protocol("organization scope mismatch".into()));
        }
    }
    let mut transaction = db.begin().await?;
    if let Some(organization_id) = claims.organization_id.as_deref() {
        let principal_id = claims
            .principal_id
            .as_deref()
            .or(claims.uid.as_deref())
            .ok_or_else(|| sqlx::Error::Protocol("principal scope missing".into()))?;
        crate::db::set_tenant_context_for_organization(
            &mut transaction,
            principal_id,
            organization_id,
        )
        .await
        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    } else {
        crate::db::set_global_scope(&mut transaction)
            .await
            .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    }
    Ok(transaction)
}

fn parse_timestamp(value: Option<&str>, field: &str) -> Result<Option<DateTime<Utc>>, AuthError> {
    value
        .map(|value| {
            DateTime::parse_from_rfc3339(value)
                .map(|parsed| parsed.with_timezone(&Utc))
                .map_err(|_| AuthError::InvalidRequest(format!("{field} must be RFC3339")))
        })
        .transpose()
}

fn redact_audit_detail(detail: Option<String>) -> Option<String> {
    detail.map(|value| {
        if let Ok(mut json_value) = serde_json::from_str::<Value>(&value) {
            redact_audit_json_value(&mut json_value);
            return json_value.to_string();
        }
        value
            .split_whitespace()
            .map(|part| {
                let lower = part.to_ascii_lowercase();
                if SENSITIVE_AUDIT_KEYS.iter().any(|key| {
                    lower.starts_with(&format!("{key}=")) || lower.starts_with(&format!("{key}:"))
                }) {
                    part.split_once(['=', ':'])
                        .map(|(key, _)| format!("{key}=[REDACTED]"))
                        .unwrap_or_else(|| "[REDACTED]".to_string())
                } else if part.len() >= 24 && part.matches('.').count() == 2 {
                    "[REDACTED_TOKEN]".to_string()
                } else {
                    part.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    })
}

fn redact_audit_json_value(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (key, child) in fields.iter_mut() {
                if SENSITIVE_AUDIT_KEYS
                    .iter()
                    .any(|sensitive| key.eq_ignore_ascii_case(sensitive))
                {
                    *child = Value::String("[REDACTED]".to_string());
                } else {
                    redact_audit_json_value(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_audit_json_value),
        _ => {}
    }
}

fn runtime_metric_snapshot(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(' ')?;
            if name.contains('{') || name.starts_with('#') {
                return None;
            }
            value
                .trim()
                .parse::<u64>()
                .ok()
                .map(|value| (name.to_string(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{redact_audit_detail, runtime_metric_snapshot};

    #[test]
    fn redacts_credentials_in_json_and_text_audit_details() {
        assert_eq!(
            redact_audit_detail(Some(r#"{"password":"secret","ok":true}"#.into())).as_deref(),
            Some(r#"{"ok":true,"password":"[REDACTED]"}"#)
        );
        assert_eq!(
            redact_audit_detail(Some("client_secret=secret action=login".into())).as_deref(),
            Some("client_secret=[REDACTED] action=login")
        );
    }

    #[test]
    fn runtime_snapshot_ignores_comments_and_labels() {
        let snapshot = runtime_metric_snapshot(
            "# HELP keylo_requests_total total\nkeylo_requests_total 3\nkeylo_latency{le=\"10\"} 2\n",
        );
        assert_eq!(snapshot.get("keylo_requests_total"), Some(&3));
        assert!(!snapshot.contains_key("keylo_latency"));
    }
}
