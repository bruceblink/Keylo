//! Read organization audit events and the current actor's operation receipts.

use super::{
    audit::{self, AuditFilter},
    browser,
    business_write::{self, BusinessScope},
    inbox_routes, inbox_write, operations,
    organization_routes::{access, database_failure, not_found},
    personal_profile, personal_profile_routes,
    routes::{self, RequestId},
    session_routes, sessions, workspace_tabs,
};
use crate::{db, state::AppState};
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
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    if !browser::read_origin_allowed(&headers, &state.config.cors_allowed_origins) {
        return routes::forbidden(&id);
    }
    if let Some(response) = routes::rate_failure(&state, &id, "console.operation.read", true).await
    {
        return response;
    }
    let Some(browser) = session_routes::browser_state(&state, &headers) else {
        return session_routes::unauthenticated(&id);
    };
    let Some(token) = browser.session_token() else {
        return session_routes::unauthenticated(&id);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let location = match locate_operation(pool, token, &operation_id).await {
        Ok(Some(location)) => location,
        Ok(None) => return session_routes::unauthenticated(&id),
        Err(_) => return database_failure(&id),
    };
    let Some(location) = location else {
        return not_found(&id);
    };
    if location.organization_id.is_none() && location.permission == personal_profile::PERMISSION {
        return personal_profile_routes::receipt(pool, token, &operation_id, &id).await;
    }
    if location.organization_id.is_none() && location.permission == workspace_tabs::PERMISSION {
        return personal_profile_routes::receipt_for(
            pool,
            token,
            &operation_id,
            &id,
            workspace_tabs::PERMISSION,
        )
        .await;
    }
    if location.organization_id.is_none() && location.permission == inbox_write::PERMISSION {
        if !business_write::enabled(&state) {
            return not_found(&id);
        }
        return inbox_routes::receipt(pool, token, &operation_id, &id).await;
    }
    business_receipt(&state, &id, pool, token, &operation_id, location).await
}

/// Reauthorize the original business scope before returning its receipt.
async fn business_receipt(
    state: &AppState,
    id: &RequestId,
    pool: &sqlx::PgPool,
    token: &str,
    operation_id: &str,
    location: operations::OperationLocation,
) -> Response {
    let policy_permission =
        location.organization_id.is_none() && location.permission == "platform.parameters.write";
    if !session_routes::organization_management(state) && !policy_permission {
        return not_found(id);
    }
    let scope = match location.organization_id.as_deref() {
        Some(org) => BusinessScope::Organization(org),
        None if business_write::enabled(state) || policy_permission => BusinessScope::Platform,
        None => return not_found(id),
    };
    let mut access = match business_write::read_authorize(
        pool,
        token,
        scope,
        Some(&location.permission),
    )
    .await
    {
        Ok(Ok(access)) => access,
        Ok(Err(error)) => return business_write::access_error(id, error),
        Err(_) => return database_failure(id),
    };
    if !additional_receipt_permissions(&location.permission, &access.permissions) {
        return routes::forbidden(id);
    }
    match operations::read(
        &mut access.tx,
        operation_id,
        scope.organization_id(),
        &access.session.user_id,
    )
    .await
    {
        Ok(Some(row)) => {
            if row.permission != location.permission {
                return routes::forbidden(id);
            }
            if policy_permission {
                match session_policy_receipt_allowed(&mut access, row.audit_event_id.as_deref())
                    .await
                {
                    Ok(Some(true)) => {}
                    Ok(Some(false)) => return routes::forbidden(id),
                    Ok(None)
                        if !session_routes::organization_management(state)
                            || !business_write::enabled(state) =>
                    {
                        return not_found(id)
                    }
                    Ok(None) => {}
                    Err(_) => return database_failure(id),
                }
            }
            if matches!(
                location.permission.as_str(),
                "platform.private_ca.profiles.write" | "platform.workload_identities.write"
            ) {
                match platform_receipt_allowed(
                    &mut access,
                    &location.permission,
                    row.audit_event_id.as_deref(),
                )
                .await
                {
                    Ok(true) => {}
                    Ok(false) => return routes::forbidden(id),
                    Err(_) => return database_failure(id),
                }
            }
            if row.expired {
                return routes::error(
                    id,
                    StatusCode::GONE,
                    "operation_expired",
                    "操作回执已过期。",
                );
            }
            match row.receipt() {
                Ok(receipt) => Json(receipt).into_response(),
                Err(_) => database_failure(id),
            }
        }
        Ok(None) => not_found(id),
        Err(_) => database_failure(id),
    }
}

/// A session-policy receipt retains the same named administrator and read
/// permission checks as its original write. Other parameter receipts use
/// their existing authorization rules.
async fn session_policy_receipt_allowed(
    access: &mut business_write::BusinessReadAccess<'_>,
    audit_id: Option<&str>,
) -> anyhow::Result<Option<bool>> {
    let action: Option<String> =
        sqlx::query_scalar("SELECT action FROM console_platform_audit_events WHERE id = $1")
            .bind(audit_id)
            .fetch_optional(&mut *access.tx)
            .await?;
    if action.as_deref() != Some("session_policy.replace") {
        return Ok(None);
    }
    let user = access.session.user_id.clone();
    let admin = super::session_policy_routes::can_manage(&mut access.tx, &user).await?;
    Ok(Some(
        admin
            && access
                .permissions
                .iter()
                .any(|p| p == "platform.parameters.read"),
    ))
}

// Check additional permissions required to view the original operation.
fn additional_receipt_permissions(permission: &str, permissions: &[String]) -> bool {
    let required: &[&str] = match permission {
        "organization.roles.create" => &["organization.roles.read"],
        "organization.roles.write" => &[
            "organization.roles.read",
            "organization.members.read",
            "organization.members.roles.read",
            "organization.members.roles.write",
        ],
        "organization.departments.write" => &["organization.departments.read"],
        "organization.applications.write" => &["organization.applications.read"],
        "organization.oidc_clients.write" => &[
            "organization.oidc_clients.read",
            "organization.applications.read",
        ],
        "organization.dictionary_job_results.delete" => &[
            "organization.dictionaries.read",
            "organization.dictionaries.export",
        ],
        _ => &[],
    };
    required
        .iter()
        .all(|p| permissions.iter().any(|value| value == p))
}

/// Creation receipts require trust-domain read access. Status receipts retain
/// their existing permissions. Unknown or missing audit actions fail closed.
async fn platform_receipt_allowed(
    access: &mut business_write::BusinessReadAccess<'_>,
    permission: &str,
    audit_event_id: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let action: Option<String> =
        sqlx::query_scalar("SELECT action FROM console_platform_audit_events WHERE id = $1")
            .bind(audit_event_id)
            .fetch_optional(&mut *access.tx)
            .await?;
    Ok(match (permission, action.as_deref()) {
        (
            "platform.identity_sources.write",
            Some(
                "identity_source.create"
                | "identity_source.replace"
                | "identity_source.enable"
                | "identity_source.disable",
            ),
        ) => access
            .permissions
            .iter()
            .any(|p| p == "platform.identity_sources.read"),
        ("platform.private_ca.profiles.write", Some("certificate_profile.create"))
        | ("platform.workload_identities.write", Some("workload_identity.create")) => access
            .permissions
            .iter()
            .any(|p| p == "platform.private_ca.trust_domains.read"),
        ("platform.private_ca.profiles.write", Some("certificate_profile.activate"))
        | (
            "platform.workload_identities.write",
            Some("workload_identity.disable" | "workload_identity.revoke"),
        ) => true,
        _ => false,
    })
}

// A nested option distinguishes an invalid session from an invisible key.
async fn locate_operation(
    pool: &sqlx::PgPool,
    token: &str,
    operation_id: &str,
) -> anyhow::Result<Option<Option<operations::OperationLocation>>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(None);
    };
    let location = operations::locate(&mut tx, operation_id, &session.user_id).await?;
    tx.commit().await?;
    Ok(Some(location))
}

pub(super) async fn platform_audit_events(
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
    let filter = match AuditFilter::parse(query.as_deref()) {
        Ok(filter) => filter,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match audit::platform_events(&mut access.tx, filter).await {
        Ok(events) => Json(events).into_response(),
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
