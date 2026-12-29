//! Revoke an issued platform certificate with a bound proof and durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    platform_certificate_store as store,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevocationInput {
    reason: String,
}

impl RevocationInput {
    pub fn validate(mut self) -> Result<Self, ()> {
        self.reason = self.reason.trim().to_owned();
        if self.reason.is_empty() || self.reason.len() > 2048 || self.reason.contains('\0') {
            return Err(());
        }
        Ok(self)
    }
}

fn fingerprint(id: &str, input: &RevocationInput, version: &str) -> String {
    let bytes = serde_json::to_vec(&("certificate.revoke", id, &input.reason, version))
        .expect("certificate revocation serializes");
    hex::encode(Sha256::digest(bytes))
}

pub(super) struct Revocation<'a> {
    pub id: &'a str,
    pub input: &'a RevocationInput,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl Revocation<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: "certificate.revoke".into(),
            target: self.id.into(),
            content_digest: fingerprint(self.id, self.input, self.version),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: "certificate.revoke",
            target_type: "certificate",
            target_id: self.id,
            request_id: self.request_id,
        }
    }
}

/// Revocation, both audit records, proof consumption and receipt commit together.
pub(super) async fn revoke(
    pool: &PgPool,
    token: &str,
    input: &Revocation<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Platform,
        "platform.private_ca.certificates.write",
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
    if !access.totp_enabled {
        return Ok(Decision::Forbidden);
    }
    let actor = access.session.user_id.clone();
    let digest = fingerprint(input.id, input.input, input.version);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: "platform.private_ca.certificates.write",
        fingerprint: &digest,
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
    input: &Revocation<'_>,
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
    let Some(current) = store::get(&mut access.tx, input.id, true).await? else {
        return Ok(Decision::NotFound);
    };
    if current.etag() != input.version {
        return failure(
            access,
            ctx,
            input,
            412,
            "version_conflict",
            "证书已变化，请刷新。",
        )
        .await;
    }
    if current.entry.status != "issued" {
        return failure(
            access,
            ctx,
            input,
            409,
            "invalid_transition",
            "仅已签发证书可以撤销。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let updated =
        store::revoke(&mut access.tx, input.id, &input.input.reason, ctx.actor_id).await?;
    let response = StoredResponse {
        status: 200,
        etag: Some(updated.etag()),
        body: serde_json::to_value(updated.entry)?,
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

async fn failure(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &Revocation<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        etag: None,
        body: json!({"code":code,"message":message,"request_id":input.request_id}),
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_certificate_revocation_tests.rs"]
mod tests;
