//! Replace an owned role after reviewing its current permissions and direct members.

use super::{
    audit,
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    organization_policy::RolePolicy,
    organization_role_create_input::CreateRole,
    organization_role_edit_context::{self as context, EditAccess, EditSnapshot},
    sessions,
    step_up::StepUpBinding,
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::BTreeSet;

pub(super) struct EditInput<'a> {
    pub organization: &'a str,
    pub role_id: &'a str,
    pub role: &'a CreateRole,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

fn fingerprint(org: &str, role: &str, version: &str, input: &CreateRole) -> String {
    let data = serde_json::to_vec(&(
        "role.replace",
        org,
        role,
        version,
        &input.name,
        &input.permissions,
    ))
    .expect("role edit fields are serializable");
    hex::encode(Sha256::digest(data))
}

impl EditInput<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.into(),
            operation: "role.replace".into(),
            target: self.role_id.into(),
            content_digest: fingerprint(self.organization, self.role_id, self.version, self.role),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }
}

pub(super) async fn replace(pool: &PgPool, token: &str, input: &EditInput<'_>) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.organization),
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
    input: &EditInput<'_>,
) -> Result<Decision> {
    let policy = access
        .organization_policy
        .as_ref()
        .expect("organization access")
        .clone();
    if !context::can_edit(&policy) || !input.role.permissions.iter().all(|p| policy.allows(p)) {
        return Ok(Decision::Forbidden);
    }
    let snapshot =
        match context::load(&mut access.tx, input.organization, input.role_id, &policy).await? {
            EditAccess::Missing => return Ok(Decision::NotFound),
            EditAccess::Forbidden => return Ok(Decision::Forbidden),
            EditAccess::Ready(snapshot) => snapshot,
        };
    let digest = fingerprint(input.organization, input.role_id, input.version, input.role);
    let actor = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: context::PERMISSION,
        fingerprint: &digest,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    if snapshot.etag != input.version {
        return failure(
            access,
            &ctx,
            input,
            412,
            "version_conflict",
            "角色或关联成员已变化，请重新核对。",
        )
        .await;
    }
    if snapshot.record.organization_role_status != "active" {
        return failure(
            access,
            &ctx,
            input,
            409,
            "invalid_transition",
            "请先启用角色再修改。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    if name_taken(access, input).await? {
        return failure(
            access,
            &ctx,
            input,
            409,
            "role_name_conflict",
            "本组织已存在同名角色。",
        )
        .await;
    }
    if snapshot.record.organization_role_name.as_deref() != Some(input.role.name.as_str())
        || snapshot.record.permissions != input.role.permissions
    {
        update(access, input).await?;
    }
    success(access, &ctx, input, &policy, &snapshot.record.permissions).await
}

async fn name_taken(
    access: &mut business_write::BusinessAccess<'_>,
    input: &EditInput<'_>,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM roles WHERE owner_organization_id = $1
         AND lower(organization_role_name) = lower($2) AND id <> $3)",
    )
    .bind(input.organization)
    .bind(&input.role.name)
    .bind(input.role_id)
    .fetch_one(&mut *access.tx)
    .await?)
}

async fn update(
    access: &mut business_write::BusinessAccess<'_>,
    input: &EditInput<'_>,
) -> Result<()> {
    sqlx::query(
        "SELECT set_config('keylo.console_role_replace_operation', $1, true),
                set_config('keylo.console_role_replace_id', $2, true)",
    )
    .bind(input.operation)
    .bind(input.role_id)
    .execute(&mut *access.tx)
    .await?;
    let changed = sqlx::query(
        "UPDATE roles SET organization_role_name = $1, version = version + 1, updated_at = clock_timestamp()
         WHERE id = $2 AND owner_organization_id = $3",
    ).bind(&input.role.name).bind(input.role_id).bind(input.organization)
        .execute(&mut *access.tx).await?.rows_affected();
    anyhow::ensure!(changed == 1, "role was not updated");
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
        .bind(input.role_id)
        .execute(&mut *access.tx)
        .await?;
    for permission in &input.role.permissions {
        let inserted = sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2",
        ).bind(input.role_id).bind(permission).execute(&mut *access.tx).await?.rows_affected();
        anyhow::ensure!(inserted == 1, "product permission is missing");
    }
    Ok(())
}

async fn success(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &EditInput<'_>,
    policy: &RolePolicy,
    before: &[String],
) -> Result<Decision> {
    let permissions = sessions::organization_permissions(
        &mut access.tx,
        &access.session.principal_id,
        input.organization,
    )
    .await?;
    let current_policy = RolePolicy::new(permissions.into_iter().collect());
    let updated: EditSnapshot = context::after_edit(
        &mut access.tx,
        input.organization,
        input.role_id,
        policy,
        &current_policy,
    )
    .await?;
    // Compare persisted names while the organization write lock is still held.
    let before: Vec<_> = before
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let after: Vec<_> = updated
        .record
        .permissions
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let response = StoredResponse {
        status: 200,
        body: serde_json::to_value(updated.body.role)?,
        etag: Some(updated.etag),
    };
    if before != after {
        let event = audit::record_role_definition_change(
            &mut access.tx,
            ctx,
            input.role_id,
            input.request_id,
            &before,
            &after,
        )
        .await?;
        operations::complete(&mut access.tx, ctx, input.role_id, &event, &response).await?;
    } else {
        finish(access, ctx, input, &response).await?;
    }
    Ok(Decision::Response(response))
}

async fn failure(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &EditInput<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code":code,"message":message,"request_id":input.request_id}),
        etag: None,
    };
    finish(access, ctx, input, &response).await?;
    Ok(Decision::Response(response))
}

async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &EditInput<'_>,
    response: &StoredResponse,
) -> Result<()> {
    business_write::finish(
        &mut access.tx,
        ctx,
        &BusinessEvent {
            action: "role.replace",
            target_type: "role",
            target_id: input.role_id,
            request_id: input.request_id,
        },
        response,
    )
    .await
}

#[cfg(test)]
#[path = "organization_role_edit_tests.rs"]
mod tests;
