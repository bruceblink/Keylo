//! Revoke an issued platform certificate with a bound proof and durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_certificate_store as store, sensitive_write,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use serde::Deserialize;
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
    let mut access =
        match sensitive_write::authorize(pool, token, "platform.private_ca.certificates.write")
            .await?
        {
            Ok(access) => access,
            Err(decision) => return Ok(decision),
        };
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
    sensitive_write::close(access, decision).await
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &Revocation<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    if let Some(decision) = sensitive_write::claim(access, ctx).await? {
        return Ok(decision);
    }
    let Some(current) = store::get(&mut access.tx, input.id, true).await? else {
        return Ok(Decision::NotFound);
    };
    if current.etag() != input.version {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
            412,
            "version_conflict",
            "证书已变化，请刷新。",
        )
        .await;
    }
    if current.entry.status != "issued" {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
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
    let updated = store::revoke(
        &mut access.tx,
        input.id,
        &input.input.reason,
        ctx.operation_id,
    )
    .await?;
    let response = StoredResponse {
        status: 200,
        etag: Some(updated.etag()),
        body: serde_json::to_value(updated.entry)?,
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_certificate_revocation_tests.rs"]
mod tests;
