//! Activate a draft platform certificate profile with a bound proof and durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_profile_store as store, sensitive_write,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use serde::{de::Error, Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusUpdate {
    #[serde(deserialize_with = "active_status")]
    status: String,
}

fn active_status<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let status = String::deserialize(deserializer)?;
    if status != "active" {
        return Err(D::Error::custom("expected active"));
    }
    Ok(status)
}

fn fingerprint(id: &str, input: &StatusUpdate, version: &str) -> String {
    let bytes = serde_json::to_vec(&("certificate_profile.activate", id, &input.status, version))
        .expect("certificate profile status serializes");
    hex::encode(Sha256::digest(bytes))
}

pub(super) struct StatusChange<'a> {
    pub id: &'a str,
    pub input: &'a StatusUpdate,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl StatusChange<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: "certificate_profile.activate".into(),
            target: self.id.into(),
            content_digest: fingerprint(self.id, self.input, self.version),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: "certificate_profile.activate",
            target_type: "certificate_profile",
            target_id: self.id,
            request_id: self.request_id,
        }
    }
}

/// The profile, both audits, proof consumption and receipt share one transaction.
pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &StatusChange<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match sensitive_write::authorize(
        pool,
        token,
        "platform.private_ca.profiles.write",
    )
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
        permission: "platform.private_ca.profiles.write",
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
            "证书签发策略或信任域已变化，请刷新。",
        )
        .await;
    }
    if !current.activation_available {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
            409,
            "invalid_transition",
            "仅父信任域启用的草稿策略可以激活。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let updated = store::activate(&mut access.tx, input.id).await?;
    let response = StoredResponse {
        status: 200,
        etag: Some(updated.etag()),
        body: serde_json::to_value(updated)?,
    };
    business_write::finish_with_system_audit(
        &mut access.tx,
        ctx,
        &input.event(),
        &response,
        "private_ca.profile.activated",
    )
    .await?;
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_profile_status_tests.rs"]
mod tests;
