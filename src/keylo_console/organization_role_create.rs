//! Create an unassigned organization role with a bounded delegation scope.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    organization_policy::role_view,
    organization_role_create_input::CreateRole,
    organization_store::organization_role_records,
    step_up::StepUpBinding,
};
use anyhow::Result;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub(super) const PERMISSION: &str = "organization.roles.create";

pub(super) struct CreateInput<'a> {
    pub organization: &'a str,
    pub role: &'a CreateRole,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl CreateInput<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.into(),
            operation: "role.create".into(),
            target: self.role.name.clone(),
            content_digest: self.role.fingerprint(self.organization),
            version: String::new(),
            idempotency_key: self.operation.into(),
        })
    }
}

pub(super) async fn create(
    pool: &PgPool,
    token: &str,
    input: &CreateInput<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.organization),
        PERMISSION,
    )
    .await?
    {
        Ok(access) => access,
        Err(business_write::BusinessAccessError::Unauthenticated) => {
            return Ok(Decision::Unauthenticated);
        }
        Err(business_write::BusinessAccessError::NotFound) => return Ok(Decision::NotFound),
        Err(business_write::BusinessAccessError::Forbidden) => return Ok(Decision::Forbidden),
    };
    let decision = decide(&mut access, token, input, binding).await?;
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
    input: &CreateInput<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let policy = access
        .organization_policy
        .as_ref()
        .expect("organization access")
        .clone();
    if !policy.allows("organization.roles.read")
        || !input.role.permissions.iter().all(|p| policy.allows(p))
    {
        return Ok(Decision::Forbidden);
    }
    let fingerprint = input.role.fingerprint(input.organization);
    let actor = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: PERMISSION,
        fingerprint: &fingerprint,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::Replay(response) => {
            if response.status == 201 {
                let Some(id) = response.body["id"].as_str() else {
                    return Ok(Decision::Forbidden);
                };
                let roles =
                    organization_role_records(&mut access.tx, input.organization, &[id.into()])
                        .await?;
                if !roles
                    .first()
                    .is_some_and(|role| role_view(role, &policy, input.organization).is_some())
                {
                    return Ok(Decision::Forbidden);
                }
            }
            return Ok(Decision::Response(response));
        }
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    // A new operation must consume its proof before recording any business result.
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    // A name conflict is recorded in the same transaction as its receipt.
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM roles WHERE owner_organization_id = $1
         AND lower(organization_role_name) = lower($2))",
    )
    .bind(input.organization)
    .bind(&input.role.name)
    .fetch_one(&mut *access.tx)
    .await?;
    let role_id = format!("keylo-console-org-role-{}", Uuid::new_v4());
    if duplicate {
        let response = StoredResponse {
            status: 409,
            body: json!({"code":"role_name_conflict","message":"本组织已存在同名角色。","request_id":input.request_id}),
            etag: None,
        };
        finish(&mut access.tx, &ctx, input, &role_id, &response).await?;
        return Ok(Decision::Response(response));
    }
    insert(&mut access.tx, input, &role_id).await?;
    let records = organization_role_records(
        &mut access.tx,
        input.organization,
        std::slice::from_ref(&role_id),
    )
    .await?;
    let role = records
        .first()
        .and_then(|role| role_view(role, &policy, input.organization))
        .ok_or_else(|| anyhow::anyhow!("created organization role is unavailable"))?;
    let response = StoredResponse {
        status: 201,
        body: serde_json::to_value(role)?,
        etag: None,
    };
    finish(&mut access.tx, &ctx, input, &role_id, &response).await?;
    Ok(Decision::Response(response))
}

async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    input: &CreateInput<'_>,
    role: &str,
) -> Result<()> {
    sqlx::query(
        "SELECT set_config('keylo.console_role_create_operation', $1, true),
                set_config('keylo.console_role_create_id', $2, true)",
    )
    .bind(input.operation)
    .bind(role)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope, owner_organization_id, organization_role_name)
         VALUES ($1, $1, 'user', false, 'organization', $2, $3)",
    )
    .bind(role)
    .bind(input.organization)
    .bind(&input.role.name)
    .execute(&mut **tx)
    .await?;
    for permission in &input.role.permissions {
        let inserted = sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id)
             SELECT $1, id FROM permissions WHERE name = $2",
        )
        .bind(role)
        .bind(permission)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        anyhow::ensure!(inserted == 1, "product permission is missing");
    }
    Ok(())
}

async fn finish(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    input: &CreateInput<'_>,
    role: &str,
    response: &StoredResponse,
) -> Result<()> {
    business_write::finish(
        tx,
        ctx,
        &BusinessEvent {
            action: "role.create",
            target_type: "role",
            target_id: role,
            request_id: input.request_id,
        },
        response,
    )
    .await
}
