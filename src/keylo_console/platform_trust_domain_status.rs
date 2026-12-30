//! Disable an active platform trust domain with a bound proof and durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_trust_domain_store as store, sensitive_write,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use serde::{de::Error, Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusUpdate {
    #[serde(deserialize_with = "disabled_status")]
    status: String,
}

fn disabled_status<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let status = String::deserialize(deserializer)?;
    if status != "disabled" {
        return Err(D::Error::custom("expected disabled"));
    }
    Ok(status)
}

fn fingerprint(id: &str, input: &StatusUpdate, version: &str) -> String {
    let bytes = serde_json::to_vec(&("trust_domain.disable", id, &input.status, version))
        .expect("trust domain status serializes");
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
            operation: "trust_domain.disable".into(),
            target: self.id.into(),
            content_digest: fingerprint(self.id, self.input, self.version),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: "trust_domain.disable",
            target_type: "trust_domain",
            target_id: self.id,
            request_id: self.request_id,
        }
    }
}

/// The domain, both audits, proof consumption and receipt share one transaction.
pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &StatusChange<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access =
        match sensitive_write::authorize(pool, token, "platform.private_ca.trust_domains.write")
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
        permission: "platform.private_ca.trust_domains.write",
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
            "信任域已变化，请刷新。",
        )
        .await;
    }
    if current.entry.status != "active" {
        return sensitive_write::failure(
            access,
            ctx,
            &input.event(),
            409,
            "invalid_transition",
            "仅启用中的信任域可以停用。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let updated = store::disable(&mut access.tx, input.id).await?;
    let response = StoredResponse {
        status: 200,
        etag: Some(updated.etag()),
        body: serde_json::to_value(updated.entry)?,
    };
    business_write::finish_with_system_audit(
        &mut access.tx,
        ctx,
        &input.event(),
        &response,
        "private_ca.trust_domain.disabled",
    )
    .await?;
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_trust_domain_status_tests.rs"]
mod tests;
