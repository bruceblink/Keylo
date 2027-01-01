//! Shared scope, authorization and step-up checks for product business resources.

use super::{
    audit, browser,
    operations::{self, OperationContext, StoredResponse},
    organization_write::{self, WriteAccessError},
    routes::{self, RequestId},
    session_routes, sessions,
    step_up::{self, PlatformStepUpBinding, StepUpBinding},
};
use crate::{db, mode_manifest::ModeModuleState, state::AppState};
use anyhow::Result;
use axum::{http::HeaderMap, response::Response};
use sqlx::{PgPool, Postgres, Transaction};

pub(super) use super::organization_write::WriteAccessError as BusinessAccessError;

fn platform_allows(permissions: &[String], required: &str) -> bool {
    let has = |permission: &str| permissions.iter().any(|p| p == permission);
    let read = match required {
        "platform.accounts.write" => Some("platform.accounts.read"),
        "platform.identity_sources.write" => Some("platform.identity_sources.read"),
        "platform.private_ca.certificates.write" => Some("platform.private_ca.certificates.read"),
        "platform.private_ca.trust_domains.write" => Some("platform.private_ca.trust_domains.read"),
        "platform.private_ca.profiles.write" => Some("platform.private_ca.profiles.read"),
        "platform.workload_identities.write" => Some("platform.workload_identities.read"),
        _ => None,
    };
    has(required) && read.is_none_or(has)
}

#[derive(Clone, Copy)]
pub(super) enum BusinessScope<'a> {
    Platform,
    Organization(&'a str),
}

impl<'a> BusinessScope<'a> {
    pub fn organization_id(self) -> Option<&'a str> {
        match self {
            Self::Platform => None,
            Self::Organization(id) => Some(id),
        }
    }
}

pub(super) enum BusinessBinding {
    Platform(PlatformStepUpBinding),
    Organization(StepUpBinding),
}

#[cfg(test)]
impl BusinessBinding {
    fn digest(&self) -> Option<String> {
        match self {
            Self::Platform(binding) => binding.digest(),
            Self::Organization(binding) => binding.digest(),
        }
    }
}

#[cfg(test)]
#[path = "business_write_tests.rs"]
mod tests;

pub(super) struct BusinessAccess<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub session: sessions::LiveSession,
    pub totp_enabled: bool,
    pub unsupported_factor: bool,
    pub organization_policy: Option<super::organization_policy::RolePolicy>,
}

/// Read access retains the permissions checked in the same snapshot.
pub(super) struct BusinessReadAccess<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub session: sessions::LiveSession,
    pub permissions: Vec<String>,
}

pub(super) fn enabled(state: &AppState) -> bool {
    let manifest = state.config.mode.mode_manifest();
    ["resources", "organization-management"].iter().all(|name| {
        manifest
            .module(name)
            .is_some_and(|m| m.state == ModeModuleState::Enabled)
    })
}

pub(super) async fn browser_token(
    state: &AppState,
    id: &RequestId,
    headers: &HeaderMap,
    permission: &str,
) -> Result<String, Box<Response>> {
    if !enabled(state) {
        return Err(Box::new(routes::error(
            id,
            axum::http::StatusCode::NOT_FOUND,
            "not_found",
            "资源不存在或不可见。",
        )));
    }
    organization_write::browser_token(state, id, headers, permission).await
}

/// Check the browser boundary before reading a business resource.
pub(super) async fn read_access<'a>(
    state: &'a AppState,
    id: &RequestId,
    headers: &HeaderMap,
    scope: BusinessScope<'_>,
    permission: Option<&str>,
) -> Result<BusinessReadAccess<'a>, Box<Response>> {
    if !enabled(state) {
        return Err(Box::new(super::organization_routes::not_found(id)));
    }
    if !browser::read_origin_allowed(headers, &state.config.cors_allowed_origins) {
        return Err(Box::new(routes::forbidden(id)));
    }
    if let Some(response) = routes::rate_failure(
        state,
        id,
        permission.unwrap_or("console.business.read"),
        true,
    )
    .await
    {
        return Err(Box::new(response));
    }
    let Some(browser) = session_routes::browser_state(state, headers) else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    let Some(token) = browser.session_token() else {
        return Err(Box::new(session_routes::unauthenticated(id)));
    };
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(routes::unavailable(id)));
    };
    match read_authorize(pool, token, scope, permission).await {
        Ok(Ok(access)) => Ok(access),
        Ok(Err(error)) => Err(Box::new(access_error(id, error))),
        Err(_) => Err(Box::new(routes::unavailable(id))),
    }
}

/// Organization writes use the existing organization lock and membership checks.
/// Platform writes serialize with a transaction lock independent of any organization.
pub(super) async fn authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    scope: BusinessScope<'_>,
    permission: &str,
) -> Result<Result<BusinessAccess<'a>, WriteAccessError>> {
    if let BusinessScope::Organization(org) = scope {
        let access = match organization_write::authorize(pool, token, org, permission).await? {
            Ok(access) => access,
            Err(error) => return Ok(Err(error)),
        };
        let mut access = BusinessAccess {
            tx: access.tx,
            session: access.session,
            totp_enabled: access.totp_enabled,
            unsupported_factor: access.unsupported_factor,
            organization_policy: Some(access.policy),
        };
        set_business_organization(&mut access.tx, org).await?;
        return Ok(Ok(access));
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(1902471184)")
        .execute(&mut *tx)
        .await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, true).await? else {
        return Ok(Err(WriteAccessError::Unauthenticated));
    };
    let permissions = sessions::platform_permissions(&mut tx, &session.user_id).await?;
    if !platform_allows(&permissions, permission) {
        return Ok(Err(WriteAccessError::Forbidden));
    }
    let Some(account) = sessions::lock_account(&mut tx, &session.user_id).await? else {
        return Ok(Err(WriteAccessError::Unauthenticated));
    };
    let (totp_enabled, passkey, _) = sessions::factor_policy(&mut tx, &account).await?;
    Ok(Ok(BusinessAccess {
        tx,
        session,
        totp_enabled,
        unsupported_factor: passkey && !totp_enabled,
        organization_policy: None,
    }))
}

/// Read authorization and pagination share a consistent snapshot.
pub(super) async fn read_authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    scope: BusinessScope<'_>,
    permission: Option<&str>,
) -> Result<Result<BusinessReadAccess<'a>, WriteAccessError>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(Err(WriteAccessError::Unauthenticated));
    };
    let permissions = match scope {
        BusinessScope::Platform => {
            sessions::platform_permissions(&mut tx, &session.user_id).await?
        }
        BusinessScope::Organization(org) => {
            if session.organization_id.as_deref() != Some(org) {
                return Ok(Err(WriteAccessError::NotFound));
            }
            db::set_tenant_context_for_organization(&mut tx, &session.principal_id, org).await?;
            set_business_organization(&mut tx, org).await?;
            sessions::organization_permissions(&mut tx, &session.principal_id, org).await?
        }
    };
    let denied = permission.is_some_and(|p| match scope {
        BusinessScope::Platform => !platform_allows(&permissions, p),
        BusinessScope::Organization(_) => !permissions.iter().any(|allowed| allowed == p),
    });
    if denied {
        return Ok(Err(WriteAccessError::Forbidden));
    }
    Ok(Ok(BusinessReadAccess {
        tx,
        session,
        permissions,
    }))
}

/// Restrict business tables to the verified organization within the tenant.
async fn set_business_organization(tx: &mut Transaction<'_, Postgres>, org: &str) -> Result<()> {
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(org)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) enum StepUpDecision {
    Ready,
    Required,
    Forbidden,
    Unavailable,
}

pub(super) struct BusinessEvent<'a> {
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub request_id: &'a str,
}

/// Save the audit event and receipt in the same transaction as the change.
pub(super) async fn finish(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    event: &BusinessEvent<'_>,
    response: &StoredResponse,
) -> Result<()> {
    finish_with_audit_id(tx, ctx, event, response).await?;
    Ok(())
}

/// Complete a platform CA change and link its global system audit to the human event.
pub(super) async fn finish_with_system_audit(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    event: &BusinessEvent<'_>,
    response: &StoredResponse,
    system_event: &str,
) -> Result<()> {
    finish_with_system_audit_detail(tx, ctx, event, response, system_event, event.target_id).await
}

/// Link a global system event to the human event and its completed receipt.
pub(super) async fn finish_with_system_audit_detail(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    event: &BusinessEvent<'_>,
    response: &StoredResponse,
    system_event: &str,
    detail: &str,
) -> Result<()> {
    let id = finish_with_audit_id(tx, ctx, event, response).await?;
    sqlx::query("INSERT INTO audit_logs (id, event_type, detail) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(system_event)
        .bind(detail)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn finish_with_audit_id(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    event: &BusinessEvent<'_>,
    response: &StoredResponse,
) -> Result<String> {
    let result = if response.status < 300 {
        "success"
    } else {
        "failed"
    };
    let id = audit::record_business(
        tx,
        ctx,
        event.action,
        event.target_type,
        event.target_id,
        event.request_id,
        result,
    )
    .await?;
    if result == "success" {
        operations::complete(tx, ctx, event.target_id, &id, response).await?;
    } else {
        operations::fail(tx, ctx, &id, response).await?;
    }
    Ok(id)
}

/// Call only after checking business conflicts and immediately before writing.
pub(super) async fn check_step_up(
    access: &mut BusinessAccess<'_>,
    token: &str,
    binding: &BusinessBinding,
    proof: Option<&str>,
) -> Result<StepUpDecision> {
    if access.unsupported_factor {
        return Ok(StepUpDecision::Unavailable);
    }
    match (access.totp_enabled, proof) {
        (false, None) => Ok(StepUpDecision::Ready),
        (true, None) => Ok(StepUpDecision::Required),
        (false, Some(_)) => Ok(StepUpDecision::Forbidden),
        (true, Some(proof)) => {
            let valid = match binding {
                BusinessBinding::Platform(b) => {
                    step_up::consume_platform_in_transaction(&mut access.tx, token, b, proof)
                        .await?
                }
                BusinessBinding::Organization(b) => {
                    step_up::consume_in_transaction(&mut access.tx, token, b, proof).await?
                }
            };
            Ok(if valid {
                StepUpDecision::Ready
            } else {
                StepUpDecision::Forbidden
            })
        }
    }
}

pub(super) async fn binding_issue(
    pool: &PgPool,
    token: &str,
    binding: &BusinessBinding,
) -> Result<Option<String>> {
    match binding {
        BusinessBinding::Platform(b) => step_up::issue_platform(pool, token, b).await,
        BusinessBinding::Organization(b) => step_up::issue(pool, token, b).await,
    }
}

pub(super) fn access_error(id: &RequestId, error: WriteAccessError) -> Response {
    match error {
        WriteAccessError::Unauthenticated => session_routes::unauthenticated(id),
        WriteAccessError::NotFound => super::organization_routes::not_found(id),
        WriteAccessError::Forbidden => routes::forbidden(id),
    }
}
