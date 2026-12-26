//! Assemble a workbench from one authorized, repeatable-read snapshot.

use super::{
    announcement_store::{self, PublishedAnnouncement},
    business_write::{self, BusinessReadAccess, BusinessScope},
    dictionary,
    organization_pagination::Page,
    organization_store,
    parameter_input::ParameterKey,
    parameter_store,
    routes::{self, RequestId},
    workbench_activity::{self, WorkbenchActivity},
};
use crate::state::AppState;
use anyhow::{Context, Result};
use axum::{
    extract::{rejection::PathRejection, Extension, Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

#[derive(Default, Serialize)]
struct WorkbenchCounts {
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dictionaries: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    announcements: Option<i64>,
}

#[derive(Serialize)]
struct Workbench<'a> {
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    welcome_message: String,
    announcement_limit: u32,
    show_activity: bool,
    counts: WorkbenchCounts,
    announcements: Vec<PublishedAnnouncement>,
    recent_activity: Vec<WorkbenchActivity>,
}

struct Settings {
    welcome: String,
    limit: u32,
    activity: bool,
    count: i64,
}

async fn settings(
    access: &mut BusinessReadAccess<'_>,
    scope: BusinessScope<'_>,
) -> Result<Settings> {
    let catalog = parameter_store::catalog(&mut access.tx, scope).await?;
    let count = catalog.len() as i64;
    let mut welcome = None;
    let mut limit = None;
    let mut activity = None;
    for row in catalog {
        let value = row.view().value;
        match row.key {
            ParameterKey::WelcomeMessage => welcome = value.as_str().map(str::to_owned),
            ParameterKey::AnnouncementLimit => {
                limit = value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| (1..=10).contains(n))
            }
            ParameterKey::ShowActivity => activity = value.as_bool(),
        }
    }
    Ok(Settings {
        welcome: welcome.context("invalid welcome parameter")?,
        limit: limit.context("invalid announcement limit")?,
        activity: activity.context("invalid activity parameter")?,
        count,
    })
}

async fn counts(
    access: &mut BusinessReadAccess<'_>,
    scope: BusinessScope<'_>,
    parameter_count: i64,
) -> Result<WorkbenchCounts> {
    let has = |permission: &str| access.permissions.iter().any(|p| p == permission);
    let (dictionary, parameter, announcement) = match scope {
        BusinessScope::Platform => (
            "platform.dictionaries.read",
            "platform.parameters.read",
            "platform.announcements.read",
        ),
        BusinessScope::Organization(_) => (
            "organization.dictionaries.read",
            "organization.parameters.read",
            "organization.announcements.read",
        ),
    };
    let members = match scope {
        BusinessScope::Organization(org) if has("organization.members.read") => {
            Some(organization_store::active_member_count(&mut access.tx, org).await?)
        }
        _ => None,
    };
    let dictionaries = if has(dictionary) {
        Some(dictionary::count(&mut access.tx, scope).await?)
    } else {
        None
    };
    let parameters = has(parameter).then_some(parameter_count);
    let announcements = if has(announcement) {
        Some(announcement_store::count(&mut access.tx, scope).await?)
    } else {
        None
    };
    Ok(WorkbenchCounts {
        members,
        dictionaries,
        parameters,
        announcements,
    })
}

async fn assemble<'a>(
    access: &mut BusinessReadAccess<'_>,
    scope: BusinessScope<'a>,
) -> Result<Workbench<'a>> {
    let settings = settings(access, scope).await?;
    let counts = counts(access, scope, settings.count).await?;
    let (platform_manager, organization_manager) =
        announcement_store::reader_managers(access, scope).await?;
    let announcements = announcement_store::published_items(
        &mut access.tx,
        scope.organization_id(),
        platform_manager,
        organization_manager,
        Page {
            number: 1,
            size: settings.limit,
        },
    )
    .await?;
    let recent_activity = if settings.activity {
        workbench_activity::recent(
            &mut access.tx,
            scope,
            &access.session.user_id,
            &access.permissions,
        )
        .await?
    } else {
        Vec::new()
    };
    Ok(Workbench {
        scope: announcement_store::scope_name(scope),
        organization_id: scope.organization_id(),
        welcome_message: settings.welcome,
        announcement_limit: settings.limit,
        show_activity: settings.activity,
        counts,
        announcements,
        recent_activity,
    })
}

async fn read(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    query: Option<String>,
) -> Response {
    let mut access = match business_write::read_access(state, id, headers, scope, None).await {
        Ok(access) => access,
        Err(response) => return *response,
    };
    if query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(id, Some("query"));
    }
    match assemble(&mut access, scope).await {
        Ok(workbench) => Json(workbench).into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console workbench unavailable");
            routes::unavailable(id)
        }
    }
}

pub(super) async fn platform(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    read(&state, &id, &headers, BusinessScope::Platform, query).await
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
    read(
        &state,
        &id,
        &headers,
        BusinessScope::Organization(&org),
        query,
    )
    .await
}
