//! Parameter updates lock the platform definition before checking its version.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    parameter_input::ParameterKey,
    parameter_store::{self, ParameterLock},
    step_up::{PlatformStepUpBinding, StepUpBinding},
};
use anyhow::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

pub(super) struct ParameterChange<'a> {
    pub scope: BusinessScope<'a>,
    pub key: ParameterKey,
    pub value: &'a Value,
    pub overridable: Option<bool>,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl ParameterChange<'_> {
    fn action(&self) -> &'static str {
        if matches!(self.scope, BusinessScope::Organization(_)) && self.value.is_null() {
            "parameter.reset"
        } else {
            "parameter.replace"
        }
    }

    fn permission(&self) -> &'static str {
        match self.scope {
            BusinessScope::Platform => "platform.parameters.write",
            BusinessScope::Organization(_) => "organization.parameters.write",
        }
    }

    fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(&(
            self.action(),
            self.scope.organization_id(),
            self.key.name(),
            self.value,
            self.overridable,
            self.version,
        ))
        .expect("parameter serializes");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        let operation = self.action().to_owned();
        let target = self.key.name().to_owned();
        let content_digest = self.fingerprint();
        let version = self.version.to_owned();
        let idempotency_key = self.operation.to_owned();
        match self.scope {
            BusinessScope::Platform => BusinessBinding::Platform(PlatformStepUpBinding {
                operation,
                target,
                content_digest,
                version,
                idempotency_key,
            }),
            BusinessScope::Organization(org) => BusinessBinding::Organization(StepUpBinding {
                organization_id: org.to_owned(),
                operation,
                target,
                content_digest,
                version,
                idempotency_key,
            }),
        }
    }
}

pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &ParameterChange<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access =
        match business_write::authorize(pool, token, input.scope, input.permission()).await? {
            Ok(access) => access,
            Err(business_write::BusinessAccessError::Unauthenticated) => {
                return Ok(Decision::Unauthenticated)
            }
            Err(business_write::BusinessAccessError::NotFound) => return Ok(Decision::NotFound),
            Err(business_write::BusinessAccessError::Forbidden) => return Ok(Decision::Forbidden),
        };
    let fingerprint = input.fingerprint();
    let actor = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: input.scope.organization_id(),
        actor_id: &actor,
        permission: input.permission(),
        fingerprint: &fingerprint,
    };
    let decision = decide(&mut access, token, input, binding, &ctx).await?;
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
    input: &ParameterChange<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    match operations::claim(&mut access.tx, ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    let lock = match input.scope {
        BusinessScope::Platform => ParameterLock::Exclusive,
        BusinessScope::Organization(_) => ParameterLock::Shared,
    };
    let Some(current) = parameter_store::load(&mut access.tx, input.scope, input.key, lock).await?
    else {
        return Ok(Decision::NotFound);
    };
    if matches!(input.scope, BusinessScope::Organization(_)) && !current.overridable {
        return failure(
            &mut access.tx,
            ctx,
            input,
            409,
            "override_disabled",
            "此参数不允许组织覆盖。",
        )
        .await;
    }
    if current.etag(input.scope.organization_id()) != input.version {
        return failure(
            &mut access.tx,
            ctx,
            input,
            412,
            "version_conflict",
            "参数已变化，请刷新。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    apply(&mut access.tx, input).await?;
    let updated =
        parameter_store::load(&mut access.tx, input.scope, input.key, ParameterLock::None)
            .await?
            .ok_or_else(|| anyhow::anyhow!("product parameter disappeared"))?;
    let response = StoredResponse {
        status: 200,
        body: serde_json::to_value(updated.view())?,
        etag: Some(updated.etag(input.scope.organization_id())),
    };
    finish(&mut access.tx, ctx, input, &response).await?;
    Ok(Decision::Response(response))
}

async fn apply(tx: &mut Transaction<'_, Postgres>, input: &ParameterChange<'_>) -> Result<()> {
    match input.scope {
        BusinessScope::Platform => {
            parameter_store::update_platform(
                tx,
                input.key,
                input.value,
                input
                    .overridable
                    .expect("platform update includes overridable"),
            )
            .await
        }
        BusinessScope::Organization(org) => {
            parameter_store::update_organization(
                tx,
                org,
                input.key,
                (!input.value.is_null()).then_some(input.value),
            )
            .await
        }
    }
}

async fn finish(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    input: &ParameterChange<'_>,
    response: &StoredResponse,
) -> Result<()> {
    let event = BusinessEvent {
        action: input.action(),
        target_type: "parameter",
        target_id: input.key.name(),
        request_id: input.request_id,
    };
    business_write::finish(tx, ctx, &event, response).await
}

async fn failure(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    input: &ParameterChange<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code":code,"message":message,"request_id":input.request_id}),
        etag: None,
    };
    finish(tx, ctx, input, &response).await?;
    Ok(Decision::Response(response))
}
