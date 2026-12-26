//! Read organization audit events and the current actor's operation receipts.

use super::{
    audit::{self, AuditFilter},
    operations,
    organization_routes::{access, database_failure, not_found},
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

pub(super) async fn operation(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(operation_id)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !operations::valid_operation_key(&operation_id) {
        return routes::invalid(&id, Some("operation_id"));
    }
    let mut access = match access(&state, &id, &headers, None, None).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match operations::read(
        &mut access.tx,
        &operation_id,
        &access.organization,
        &access.actor,
    )
    .await
    {
        Ok(Some(row)) => {
            if !access.policy.allows(&row.permission) {
                return routes::forbidden(&id);
            }
            if row.expired {
                return routes::error(
                    &id,
                    StatusCode::GONE,
                    "operation_expired",
                    "操作回执已过期。",
                );
            }
            match row.receipt() {
                Ok(receipt) => Json(receipt).into_response(),
                Err(_) => database_failure(&id),
            }
        }
        Ok(None) => not_found(&id),
        Err(_) => database_failure(&id),
    }
}

pub(super) async fn audit_events(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(organization)) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let mut access = match access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.audit.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let filter = match AuditFilter::parse(query.as_deref()) {
        Ok(filter) => filter,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match audit::events(&mut access.tx, &access.organization, &access.policy, filter).await {
        Ok(events) => Json(events).into_response(),
        Err(_) => database_failure(&id),
    }
}
