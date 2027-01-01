//! Read visible organization roles and their direct human member bindings.

use super::{
    directory_query::{DirectoryQuery, MEMBER_STATUSES},
    organization_policy::{role_view, RolePolicy, RoleRecord, RoleView},
    organization_routes,
    organization_store::{member_list, OrganizationAccess, ROLE_FIELDS, VISIBLE_ROLES_FROM},
    routes::{self, RequestId},
};
use crate::state::AppState;
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};

#[cfg(test)]
#[path = "organization_role_read_tests.rs"]
mod tests;

fn valid_path(organization: &str, role: &str) -> bool {
    [organization, role]
        .iter()
        .all(|value| !value.is_empty() && !value.chars().any(char::is_control))
}

fn can_read_role_members(policy: &RolePolicy) -> bool {
    policy.allows("organization.roles.read")
        && policy.allows("organization.members.read")
        && policy.allows("organization.members.roles.read")
}

/// Read through the same visibility filter and policy as the role list.
async fn visible_role(
    access: &mut OrganizationAccess<'_>,
    role: &str,
) -> anyhow::Result<Option<RoleView>> {
    let query = format!("SELECT {ROLE_FIELDS} {VISIBLE_ROLES_FROM} AND r.id = $2");
    let record: Option<RoleRecord> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(&access.organization)
        .bind(role)
        .fetch_optional(&mut *access.tx)
        .await?;
    Ok(record.and_then(|record| role_view(&record, &access.policy, &access.organization)))
}

pub(super) async fn role(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, role))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_path(&organization, &role) {
        return routes::invalid(&id, Some("path"));
    }
    let mut access = match organization_routes::access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.roles.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    match visible_role(&mut access, &role).await {
        Ok(Some(role)) => Json(role).into_response(),
        Ok(None) => organization_routes::not_found(&id),
        Err(_) => organization_routes::database_failure(&id),
    }
}

pub(super) async fn members(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((organization, role))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if !valid_path(&organization, &role) {
        return routes::invalid(&id, Some("path"));
    }
    let mut access = match organization_routes::access(
        &state,
        &id,
        &headers,
        Some(&organization),
        Some("organization.roles.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if !can_read_role_members(&access.policy) {
        return routes::forbidden(&id);
    }
    let query = match DirectoryQuery::parse(query.as_deref(), MEMBER_STATUSES) {
        Ok(query) => query,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match visible_role(&mut access, &role).await {
        Ok(Some(_)) => {}
        Ok(None) => return organization_routes::not_found(&id),
        Err(_) => return organization_routes::database_failure(&id),
    }
    match member_list(&mut access.tx, &access.organization, Some(&role), &query).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => organization_routes::database_failure(&id),
    }
}
