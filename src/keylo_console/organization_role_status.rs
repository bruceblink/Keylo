//! Enable or disable an owned role without changing its member bindings.

use super::{
    business_request::{self, WriteDecision as Decision},
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    organization_policy::RolePolicy,
    organization_role_edit_context::{self as context, EditAccess},
    organization_write,
    routes::{self, RequestId},
    sessions,
    step_up::StepUpBinding,
};
use crate::state::AppState;
use anyhow::Result;
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        Extension, Path, RawQuery, State,
    },
    http::HeaderMap,
    response::Response,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum RoleStatus {
    Active,
    Disabled,
}

impl RoleStatus {
    fn value(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Active => "role.enable",
            Self::Disabled => "role.disable",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusRequest {
    status: RoleStatus,
}

struct StatusInput<'a> {
    org: &'a str,
    role: &'a str,
    status: RoleStatus,
    version: &'a str,
    operation: &'a str,
    request_id: &'a str,
    proof: Option<&'a str>,
}

impl StatusInput<'_> {
    fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(&(self.status.action(), self.org, self.role, self.version))
            .expect("role status fields are serializable");
        hex::encode(Sha256::digest(bytes))
    }

    fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.org.into(),
            operation: self.status.action().into(),
            target: self.role.into(),
            content_digest: self.fingerprint(),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }
}

pub(super) async fn replace(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    payload: Result<Json<StatusRequest>, JsonRejection>,
) -> Response {
    let token =
        match organization_write::browser_token(&state, &id, &headers, context::PERMISSION).await {
            Ok(token) => token,
            Err(response) => return *response,
        };
    let Ok(Path((org, role))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    if [&org, &role]
        .iter()
        .any(|value| value.is_empty() || value.chars().any(char::is_control))
    {
        return routes::invalid(&id, Some("path"));
    }
    if query.as_deref().is_some_and(|query| !query.is_empty()) {
        return routes::invalid(&id, Some("query"));
    }
    let headers = match business_request::write_headers(&headers, &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    let Ok(Json(payload)) = payload else {
        return routes::invalid(&id, None);
    };
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = StatusInput {
        org: &org,
        role: &role,
        status: payload.status,
        version: headers.version.as_deref().expect("required version"),
        operation: &headers.operation,
        request_id: &id.0,
        proof: headers.proof.as_deref(),
    };
    match update(pool, &token, &input).await {
        Ok(decision) => {
            business_request::decision_response(decision, &state, &id, &token, &input.binding())
                .await
        }
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Console organization role status unavailable");
            routes::unavailable(&id)
        }
    }
}

async fn update(pool: &PgPool, token: &str, input: &StatusInput<'_>) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.org),
        context::PERMISSION,
    )
    .await?
    {
        Ok(access) => access,
        Err(business_write::BusinessAccessError::Unauthenticated) => {
            return Ok(Decision::Unauthenticated)
        }
        Err(business_write::BusinessAccessError::NotFound) => return Ok(Decision::NotFound),
        Err(business_write::BusinessAccessError::Forbidden) => return Ok(Decision::Forbidden),
    };
    let decision = decide(&mut access, token, input).await?;
    if matches!(decision, Decision::Response(_)) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(decision)
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &StatusInput<'_>,
) -> Result<Decision> {
    let policy = access
        .organization_policy
        .as_ref()
        .expect("organization access")
        .clone();
    let snapshot = match context::load(&mut access.tx, input.org, input.role, &policy).await? {
        EditAccess::Missing => return Ok(Decision::NotFound),
        EditAccess::Forbidden => return Ok(Decision::Forbidden),
        EditAccess::Ready(snapshot) => snapshot,
    };
    let fingerprint = input.fingerprint();
    let actor = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.org),
        actor_id: &actor,
        permission: context::PERMISSION,
        fingerprint: &fingerprint,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    if snapshot.etag != input.version {
        let response = StoredResponse {
            status: 412,
            body: json!({"code":"version_conflict","message":"角色或关联成员已变化，请重新核对。","request_id":input.request_id}),
            etag: None,
        };
        finish(access, &ctx, input, &response).await?;
        return Ok(Decision::Response(response));
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    if snapshot.record.organization_role_status != input.status.value() {
        change_status(access, input).await?;
    }
    let permissions =
        sessions::organization_permissions(&mut access.tx, &access.session.principal_id, input.org)
            .await?;
    let current_policy = RolePolicy::new(permissions.into_iter().collect());
    let updated = context::after_edit(
        &mut access.tx,
        input.org,
        input.role,
        &policy,
        &current_policy,
    )
    .await?;
    let response = StoredResponse {
        status: 200,
        body: serde_json::to_value(updated.body.role)?,
        etag: Some(updated.etag),
    };
    finish(access, &ctx, input, &response).await?;
    Ok(Decision::Response(response))
}

async fn change_status(
    access: &mut business_write::BusinessAccess<'_>,
    input: &StatusInput<'_>,
) -> Result<()> {
    sqlx::query(
        "SELECT set_config('keylo.console_role_status_operation', $1, true),
                set_config('keylo.console_role_status_id', $2, true)",
    )
    .bind(input.operation)
    .bind(input.role)
    .execute(&mut *access.tx)
    .await?;
    let changed = sqlx::query(
        "UPDATE roles SET organization_role_status = $1, version = version + 1, updated_at = clock_timestamp()
         WHERE id = $2 AND owner_organization_id = $3",
    )
    .bind(input.status.value())
    .bind(input.role)
    .bind(input.org)
    .execute(&mut *access.tx)
    .await?
    .rows_affected();
    anyhow::ensure!(changed == 1, "role status was not updated");
    Ok(())
}

async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &StatusInput<'_>,
    response: &StoredResponse,
) -> Result<()> {
    business_write::finish(
        &mut access.tx,
        ctx,
        &BusinessEvent {
            action: input.status.action(),
            target_type: "role",
            target_id: input.role,
            request_id: input.request_id,
        },
        response,
    )
    .await
}

#[cfg(test)]
#[path = "organization_role_status_tests.rs"]
mod tests;
