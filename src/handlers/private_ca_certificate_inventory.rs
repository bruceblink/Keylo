use axum::{
    extract::{rejection::QueryRejection, Query, State},
    Json,
};
use chrono::NaiveDateTime;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    db::private_ca::inventory::list_certificate_inventory, errors::AuthError, state::AppState,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CertificateStatus {
    Issued,
    Revoked,
    Expired,
    Superseded,
}

impl CertificateStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryQuery {
    limit: Option<i64>,
    status: Option<CertificateStatus>,
    trust_domain_id: Option<String>,
    after_created_at: Option<NaiveDateTime>,
    after_id: Option<String>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_control)
}

/// List public certificate metadata across platform scopes for a human administrator.
pub async fn list_certificates(
    State(state): State<AppState>,
    query: Result<Query<InventoryQuery>, QueryRejection>,
) -> Result<Json<Value>, AuthError> {
    let Query(query) = query
        .map_err(|_| AuthError::InvalidRequest("Invalid certificate inventory query".into()))?;
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit)
        || query.after_created_at.is_some() != query.after_id.is_some()
        || query.after_id.as_deref().is_some_and(|id| !valid_id(id))
        || query
            .trust_domain_id
            .as_deref()
            .is_some_and(|id| !valid_id(id))
    {
        return Err(AuthError::InvalidRequest(
            "Invalid certificate inventory query".into(),
        ));
    }
    let pool = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".into()))?;
    let mut items = list_certificate_inventory(
        pool,
        query.status.as_ref().map(CertificateStatus::as_str),
        query.trust_domain_id.as_deref(),
        query.after_created_at.zip(query.after_id.as_deref()),
        limit + 1,
    )
    .await
    .map_err(|_| AuthError::DatabaseError("Certificate inventory query failed".into()))?;
    let more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next = if more {
        items
            .last()
            .map(|item| json!({"created_at": item.created_at, "id": item.id}))
    } else {
        None
    };
    Ok(Json(
        json!({"success": true, "data": {"items": items, "next_cursor": next}}),
    ))
}
