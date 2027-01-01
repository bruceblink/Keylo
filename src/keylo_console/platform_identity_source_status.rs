//! Change platform identity-source status with a bound proof and durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_identity_source_store as store, sensitive_write,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusUpdate {
    active: bool,
}

impl StatusUpdate {
    fn action(&self) -> &'static str {
        if self.active {
            "identity_source.enable"
        } else {
            "identity_source.disable"
        }
    }
}

fn fingerprint(source_id: &str, update: &StatusUpdate, version: &str) -> String {
    let bytes = serde_json::to_vec(&(update.action(), source_id, update.active, version))
        .expect("identity source status serializes");
    hex::encode(Sha256::digest(bytes))
}

pub(super) struct StatusChange<'a> {
    pub source_id: &'a str,
    pub update: &'a StatusUpdate,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl StatusChange<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: self.update.action().to_owned(),
            target: self.source_id.to_owned(),
            content_digest: fingerprint(self.source_id, self.update, self.version),
            version: self.version.to_owned(),
            idempotency_key: self.operation.to_owned(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: self.update.action(),
            target_type: "identity_source",
            target_id: self.source_id,
            request_id: self.request_id,
        }
    }
}

/// The actor, source, proof, revocations, audit and receipt share a transaction.
pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &StatusChange<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access =
        match sensitive_write::authorize(pool, token, "platform.identity_sources.write").await? {
            Ok(access) => access,
            Err(decision) => return Ok(decision),
        };
    let actor = access.session.user_id.clone();
    let digest = fingerprint(input.source_id, input.update, input.version);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: "platform.identity_sources.write",
        fingerprint: &digest,
    };
    let decision = decide(&mut access, token, input, binding, &ctx).await?;
    sensitive_write::close(access, decision).await
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &StatusChange<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    if let Some(decision) = sensitive_write::claim(access, ctx).await? {
        return Ok(decision);
    }
    let Some(current) = store::get(&mut access.tx, input.source_id, true).await? else {
        return Ok(Decision::NotFound);
    };
    if current.etag() != input.version {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
            412,
            "version_conflict",
            "身份源已变化，请刷新。",
        )
        .await;
    }
    if current.entry.active == input.update.active {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
            409,
            "invalid_transition",
            "身份源状态未变化。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let (updated, invalidation) =
        store::update(&mut access.tx, &current, input.update.active).await?;
    let response = StoredResponse {
        status: 200,
        etag: Some(updated.etag()),
        body: serde_json::to_value(updated.entry)?,
    };
    if let Some(counts) = invalidation {
        business_write::finish_with_system_audit_detail(
            &mut access.tx,
            ctx,
            &input.event(),
            &response,
            "identity_source.disabled",
            &counts.detail(input.source_id),
        )
        .await?;
    } else {
        business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    }
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_identity_source_status_tests.rs"]
mod tests;
