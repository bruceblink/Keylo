//! Queue a query-only renewal recovery with a bound proof and durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_renewal_recovery_store::{self as store, RecoveryState},
    sensitive_write,
    step_up::PlatformStepUpBinding,
};
use crate::{
    db::{
        enqueue_scheduler_task_in_transaction, private_ca_renewal_operations::RECOVERY_TASK_TYPE,
    },
    models::EnqueueSchedulerTaskRequest,
};
use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecoveryInput {}

fn fingerprint(id: &str, version: &str) -> String {
    let bytes = serde_json::to_vec(&("certificate.renewal_recover", id, version))
        .expect("renewal recovery serializes");
    hex::encode(Sha256::digest(bytes))
}

pub(super) struct Recovery<'a> {
    pub id: &'a str,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl Recovery<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: "certificate.renewal_recover".into(),
            target: self.id.into(),
            content_digest: fingerprint(self.id, self.version),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: "certificate.renewal_recover",
            target_type: "certificate",
            target_id: self.id,
            request_id: self.request_id,
        }
    }
}

/// Proof consumption, task insertion, both audits and receipt commit together.
pub(super) async fn queue(
    pool: &PgPool,
    token: &str,
    input: &Recovery<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access =
        match sensitive_write::authorize(pool, token, "platform.private_ca.certificates.write")
            .await?
        {
            Ok(access) => access,
            Err(decision) => return Ok(decision),
        };
    let actor = access.session.user_id.clone();
    let digest = fingerprint(input.id, input.version);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: "platform.private_ca.certificates.write",
        fingerprint: &digest,
    };
    let decision = decide(&mut access, token, input, binding, &ctx).await?;
    sensitive_write::close(access, decision).await
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &Recovery<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    if let Some(decision) = sensitive_write::claim(access, ctx).await? {
        return Ok(decision);
    }
    let eligible = match store::get(&mut access.tx, input.id, true).await? {
        RecoveryState::NotFound => return Ok(Decision::NotFound),
        RecoveryState::Ineligible => {
            return sensitive_write::failure(
                access,
                ctx,
                &input.event(),
                409,
                "invalid_transition",
                "当前证书不允许续期恢复。",
            )
            .await;
        }
        RecoveryState::Eligible(eligible) => eligible,
    };
    if eligible.etag() != input.version {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
            412,
            "version_conflict",
            "证书续期状态已变化，请刷新。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let request = EnqueueSchedulerTaskRequest {
        task_type: RECOVERY_TASK_TYPE.into(),
        input: json!({"original_task_id": eligible.original_task_id, "renewal": eligible.context.input}),
        idempotency_key: Some(format!(
            "private-ca-renewal-recovery:{}:{}",
            eligible.original_task_id,
            Uuid::new_v4()
        )),
    };
    // The platform audit identifies the human. A system scheduler audit avoids
    // assigning a dual-role actor's organization Tenant to this platform event.
    let queued =
        enqueue_scheduler_task_in_transaction(&mut access.tx, &request, ctx.actor_id, None).await?;
    ensure!(!queued.idempotent, "renewal recovery task already exists");
    let response = StoredResponse {
        status: 202,
        etag: None,
        body: json!({"certificate_id":input.id,"status":"queued"}),
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_renewal_recovery_tests.rs"]
mod tests;
