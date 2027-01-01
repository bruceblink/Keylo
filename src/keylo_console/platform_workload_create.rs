//! Create a platform binding with an enrolled TOTP and atomic audit and receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_workload_create_input::{PrincipalChoice, ValidatedWorkload},
    platform_workload_create_store as store, platform_workload_store, sensitive_write, sessions,
    step_up::PlatformStepUpBinding,
};
use anyhow::{anyhow, Result};
use sqlx::PgPool;
use uuid::Uuid;

pub(super) const WRITE: &str = "platform.workload_identities.write";
pub(super) const DOMAIN_READ: &str = "platform.private_ca.trust_domains.read";

pub(super) struct CreateInput<'a> {
    pub resource: &'a ValidatedWorkload,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl CreateInput<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: "workload_identity.create".into(),
            target: "workload_identity".into(),
            content_digest: self.resource.fingerprint(),
            version: String::new(),
            idempotency_key: self.operation.into(),
        })
    }

    fn event<'a>(&'a self, id: &'a str) -> BusinessEvent<'a> {
        BusinessEvent {
            action: "workload_identity.create",
            target_type: "workload_identity",
            target_id: id,
            request_id: self.request_id,
        }
    }
}

/// Recheck all permissions and enrollment before claiming or replaying a receipt.
pub(super) async fn create(
    pool: &PgPool,
    token: &str,
    input: &CreateInput<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match sensitive_write::authorize(pool, token, WRITE).await? {
        Ok(access) => access,
        Err(decision) => return Ok(decision),
    };
    let permissions =
        sessions::platform_permissions(&mut access.tx, &access.session.user_id).await?;
    if !permissions.iter().any(|p| p == DOMAIN_READ) {
        return Ok(Decision::Forbidden);
    }
    let actor = access.session.user_id.clone();
    let digest = input.resource.fingerprint();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: WRITE,
        fingerprint: &digest,
    };
    let decision = decide(&mut access, token, input, binding, &ctx).await?;
    sensitive_write::close(access, decision).await
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &CreateInput<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    if let Some(decision) = sensitive_write::claim(access, ctx).await? {
        return Ok(decision);
    }
    let id = Uuid::new_v4().to_string();
    let name = input.resource.certificate.identity.trust_domain();
    match store::domain_active(&mut access.tx, name).await? {
        None => return Ok(Decision::NotFound),
        Some(false) => {
            return conflict(
                access,
                ctx,
                input,
                &id,
                "trust_domain_inactive",
                "仅启用中的平台信任域可以绑定工作负载。",
            )
            .await
        }
        Some(true) => {}
    }
    if let PrincipalChoice::Existing { principal_id } = &input.resource.principal {
        if !store::principal_active(&mut access.tx, principal_id).await? {
            return Ok(Decision::NotFound);
        }
    }
    if store::binding_exists(&mut access.tx, input.resource).await? {
        return conflict(
            access,
            ctx,
            input,
            &id,
            "workload_identity_conflict",
            "该证书或 SPIFFE 身份已存在绑定。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    // A concurrent insertion can win after preflight. Roll back the new device
    // before recording the conflict so no unbound principal can be committed.
    sqlx::query("SAVEPOINT workload_create")
        .execute(&mut *access.tx)
        .await?;
    if !store::insert(&mut access.tx, input.resource, &id).await? {
        sqlx::query("ROLLBACK TO SAVEPOINT workload_create")
            .execute(&mut *access.tx)
            .await?;
        sqlx::query("RELEASE SAVEPOINT workload_create")
            .execute(&mut *access.tx)
            .await?;
        return conflict(
            access,
            ctx,
            input,
            &id,
            "workload_identity_conflict",
            "该证书或 SPIFFE 身份已存在绑定。",
        )
        .await;
    }
    sqlx::query("RELEASE SAVEPOINT workload_create")
        .execute(&mut *access.tx)
        .await?;
    let value = platform_workload_store::get(&mut access.tx, &id, false)
        .await?
        .ok_or_else(|| anyhow!("created workload binding unavailable"))?;
    let response = StoredResponse {
        status: 201,
        etag: Some(value.etag()),
        body: serde_json::to_value(value.entry)?,
    };
    business_write::finish_with_system_audit(
        &mut access.tx,
        ctx,
        &input.event(&id),
        &response,
        "machine_certificate.binding.created",
    )
    .await?;
    Ok(Decision::Response(response))
}

async fn conflict(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &CreateInput<'_>,
    id: &str,
    code: &str,
    message: &str,
) -> Result<Decision> {
    sensitive_write::failure(access, ctx, &input.event(id), 409, code, message).await
}
