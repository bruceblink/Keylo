//! Management insights from one authorized audit snapshot per request.

use super::{
    approval_expiry::SYSTEM_ACTOR,
    business_write::{self, BusinessReadAccess, BusinessScope},
    dashboard::{Range, Window},
    organization_routes,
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

// Exact action names match the audit constraints. Unknown actions contribute
// only to the module denominator and never appear in the response.
const MODULE: &str = "CASE action
    WHEN 'account.enable' THEN 'accounts'
    WHEN 'account.disable' THEN 'accounts'
    WHEN 'account.profile.replace' THEN 'accounts'
    WHEN 'identity_source.enable' THEN 'identity_sources'
    WHEN 'identity_source.disable' THEN 'identity_sources'
    WHEN 'identity_source.create' THEN 'identity_sources'
    WHEN 'identity_source.replace' THEN 'identity_sources'
    WHEN 'certificate.revoke' THEN 'certificates'
    WHEN 'certificate.renewal_recover' THEN 'certificates'
    WHEN 'trust_domain.disable' THEN 'trust_domains'
    WHEN 'trust_domain.create' THEN 'trust_domains'
    WHEN 'certificate_profile.activate' THEN 'certificate_profiles'
    WHEN 'certificate_profile.create' THEN 'certificate_profiles'
    WHEN 'workload_identity.create' THEN 'workload_identities'
    WHEN 'workload_identity.disable' THEN 'workload_identities'
    WHEN 'workload_identity.revoke' THEN 'workload_identities'
    WHEN 'approval.workflow.draft' THEN 'approval_workflows'
    WHEN 'approval.workflow.publish' THEN 'approval_workflows'
    WHEN 'approval.workflow.deactivate' THEN 'approval_workflows'
    WHEN 'approval.submit' THEN 'approvals'
    WHEN 'approval.approve' THEN 'approvals'
    WHEN 'approval.reject' THEN 'approvals'
    WHEN 'approval.withdraw' THEN 'approvals'
    WHEN 'approval.expire' THEN 'approvals'
    WHEN 'approval.execute' THEN 'approvals'
    WHEN 'announcement.create' THEN 'announcements'
    WHEN 'announcement.replace' THEN 'announcements'
    WHEN 'announcement.publish' THEN 'announcements'
    WHEN 'announcement.withdraw' THEN 'announcements'
    WHEN 'announcement.reopen' THEN 'announcements'
    WHEN 'announcement.archive' THEN 'announcements'
    WHEN 'dictionary.create' THEN 'dictionaries'
    WHEN 'dictionary.replace' THEN 'dictionaries'
    WHEN 'dictionary.delete' THEN 'dictionaries'
    WHEN 'dictionary.import' THEN 'dictionaries'
    WHEN 'department.create' THEN 'members'
    WHEN 'department.replace' THEN 'members'
    WHEN 'department.disable' THEN 'members'
    WHEN 'department.enable' THEN 'members'
    WHEN 'file.create' THEN 'files'
    WHEN 'file.delete' THEN 'files'
    WHEN 'invitation.create' THEN 'invitations'
    WHEN 'job.create' THEN 'jobs'
    WHEN 'job.cancel' THEN 'jobs'
    WHEN 'job.result.delete' THEN 'jobs'
    WHEN 'member.roles.replace' THEN 'members'
    WHEN 'role.create' THEN 'members'
    WHEN 'role.replace' THEN 'members'
    WHEN 'role.disable' THEN 'members'
    WHEN 'role.enable' THEN 'members'
    WHEN 'parameter.replace' THEN 'parameters'
    WHEN 'parameter.reset' THEN 'parameters'
    ELSE 'other' END";

#[derive(FromRow, Serialize)]
struct ManagementUsers {
    current: i64,
    previous: i64,
}

#[derive(FromRow, Serialize)]
struct ModuleCount {
    module: String,
    count: i64,
}

#[derive(Serialize)]
struct Modules {
    total: i64,
    top: Vec<ModuleCount>,
}

#[derive(FromRow, Serialize)]
struct Event {
    id: String,
    action: String,
    module: String,
    result: String,
    occurred_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct Insights<'a> {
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
    management_users: ManagementUsers,
    modules: Modules,
    recent: Vec<Event>,
}

/// Build only fixed SQL fragments. Scope, time bounds and actor are bound values.
fn classified(scope: BusinessScope<'_>) -> String {
    let source = match scope {
        BusinessScope::Platform => {
            "FROM console_platform_audit_events
             WHERE current_setting('keylo.scope', true) = 'global' AND $3::text IS NULL
               AND action NOT IN ('inbox.state.replace', 'account.workspace_tabs.replace')"
        }
        BusinessScope::Organization(_) => {
            "FROM console_organization_audit_events
             WHERE tenant_id = current_setting('keylo.tenant_id', true) AND organization_id = $3"
        }
    };
    format!(
        "WITH events AS (
             SELECT id, actor_id, action, result, occurred_at {source}
             AND occurred_at >= $1 AND occurred_at < $2 AND action <> 'invitation.accept'
         ), classified AS (
             SELECT id, actor_id, action, result, occurred_at, {MODULE} AS module,
                    actor_id <> $4::text AS is_user,
                    occurred_at >= $5::timestamptz AS is_current
             FROM events
         )"
    )
}

/// Run bounded queries in the authorization snapshot. Distinct actors are
/// counted over each entire window, including failed and denied events.
async fn read<'a>(
    access: &mut BusinessReadAccess<'_>,
    org: Option<&'a str>,
    range: Range,
) -> Result<Insights<'a>> {
    let end = sqlx::query_scalar("SELECT transaction_timestamp()")
        .fetch_one(&mut *access.tx)
        .await?;
    let window = Window::new(range, end);
    let base = classified(match org {
        Some(id) => BusinessScope::Organization(id),
        None => BusinessScope::Platform,
    });
    let users = format!(
        "{base} SELECT count(DISTINCT CASE WHEN is_current THEN actor_id END) AS current,
         count(DISTINCT CASE WHEN NOT is_current THEN actor_id END) AS previous
         FROM classified WHERE module <> 'other' AND action <> 'approval.expire' AND is_user"
    );
    let management_users = sqlx::query_as(sqlx::AssertSqlSafe(users))
        .bind(window.previous_start)
        .bind(window.end)
        .bind(org)
        .bind(SYSTEM_ACTOR)
        .bind(window.start)
        .fetch_one(&mut *access.tx)
        .await?;
    let ranks = format!(
        "{base} SELECT module, count(*) AS count FROM classified WHERE is_current
         GROUP BY module ORDER BY count DESC, module COLLATE \"C\" ASC"
    );
    let mut counts: Vec<ModuleCount> = sqlx::query_as(sqlx::AssertSqlSafe(ranks))
        .bind(window.previous_start)
        .bind(window.end)
        .bind(org)
        .bind(SYSTEM_ACTOR)
        .bind(window.start)
        .fetch_all(&mut *access.tx)
        .await?;
    let total = counts.iter().map(|item| item.count).sum();
    counts.truncate(5);
    let events = format!(
        "{base} SELECT id, action, module, result, occurred_at FROM classified
         WHERE is_current AND module <> 'other' ORDER BY occurred_at DESC, id DESC LIMIT 10"
    );
    let recent = sqlx::query_as(sqlx::AssertSqlSafe(events))
        .bind(window.previous_start)
        .bind(window.end)
        .bind(org)
        .bind(SYSTEM_ACTOR)
        .bind(window.start)
        .fetch_all(&mut *access.tx)
        .await?;
    Ok(Insights {
        scope: if org.is_some() {
            "organization"
        } else {
            "platform"
        },
        organization_id: org,
        range: range.label(),
        status: "available",
        basis: "recorded_audit_events",
        coverage: "unknown",
        observed_at: window.end,
        window_start: window.start,
        previous_start: window.previous_start,
        management_users,
        modules: Modules { total, top: counts },
        recent,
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
