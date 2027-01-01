//! Change the global console session policy with an audited, replayable operation.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    sessions::lifetime::{self, SecurityPolicy},
    step_up::PlatformStepUpBinding,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

const SETTING: &str = lifetime::POLICY_KEY;
const ACTION: &str = "session_policy.replace";
const TARGET: &str = "session_policy";
const PERMISSION: &str = "platform.parameters.write";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyUpdate {
    admin_idle_minutes: i64,
    admin_absolute_minutes: i64,
    user_idle_minutes: i64,
    user_absolute_minutes: i64,
}

impl PolicyUpdate {
    pub(super) fn valid(&self) -> bool {
        self.policy(1).valid()
    }

    fn policy(&self, version: i64) -> SecurityPolicy {
        SecurityPolicy {
            admin_idle_minutes: self.admin_idle_minutes,
            admin_absolute_minutes: self.admin_absolute_minutes,
            user_idle_minutes: self.user_idle_minutes,
            user_absolute_minutes: self.user_absolute_minutes,
            version,
        }
    }

    fn digest(&self, version: &str) -> String {
        let bytes = serde_json::to_vec(&(ACTION, SETTING, self, version))
            .expect("session policy serializes");
        hex::encode(Sha256::digest(bytes))
    }
}

pub(super) struct PolicyChange<'a> {
    pub update: &'a PolicyUpdate,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl PolicyChange<'_> {
    pub(super) fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: ACTION.into(),
            target: SETTING.into(),
            content_digest: self.update.digest(self.version),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: ACTION,
            target_type: TARGET,
            target_id: SETTING,
            request_id: self.request_id,
        }
    }
}

/// The permission and named administrator checks are repeated inside the write
/// transaction. TOTP is mandatory even if other product writes permit no factor.
pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &PolicyChange<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access =
        match business_write::authorize(pool, token, BusinessScope::Platform, PERMISSION).await? {
            Ok(access) => access,
            Err(business_write::BusinessAccessError::Unauthenticated) => {
                return Ok(Decision::Unauthenticated)
            }
            Err(business_write::BusinessAccessError::NotFound) => return Ok(Decision::NotFound),
            Err(business_write::BusinessAccessError::Forbidden) => return Ok(Decision::Forbidden),
        };
    let permissions =
        super::sessions::platform_permissions(&mut access.tx, &access.session.user_id).await?;
    if !super::session_policy_routes::can_manage(&mut access.tx, &access.session.user_id).await?
        || !permissions.iter().any(|p| p == "platform.parameters.read")
        || !access.totp_enabled
    {
        return Ok(Decision::Forbidden);
    }
    let fingerprint = input.update.digest(input.version);
    let actor = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: PERMISSION,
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
    input: &PolicyChange<'_>,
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
    // Lock the setting before checking the version. Missing or malformed state
    // is an operational failure and must never silently reset the policy.
    let key: String =
        sqlx::query_scalar("SELECT key FROM system_settings WHERE key = $1 FOR UPDATE")
            .bind(SETTING)
            .fetch_one(&mut *access.tx)
            .await?;
    let current = lifetime::read_policy(&mut access.tx).await?;
    if etag(current.version) != input.version {
        let response = StoredResponse {
            status: 412,
            body: json!({"code":"version_conflict","message":"会话策略已变化，请刷新。","request_id":input.request_id}),
            etag: None,
        };
        business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
        return Ok(Decision::Response(response));
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let updated = input.update.policy(
        current
            .version
            .checked_add(1)
            .context("session policy version overflow")?,
    );
    anyhow::ensure!(updated.valid(), "invalid session policy");
    sqlx::query("UPDATE system_settings SET value = $2, updated_at = NOW() WHERE key = $1")
        .bind(key)
        .bind(serde_json::to_value(updated)?)
        .execute(&mut *access.tx)
        .await?;
    let response = StoredResponse {
        status: 200,
        body: serde_json::to_value(updated)?,
        etag: Some(etag(current.version + 1)),
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

/// Strong validator for the singleton policy's monotonically increasing version.
pub(super) fn etag(version: i64) -> String {
    let bytes = serde_json::to_vec(&(SETTING, version)).expect("policy version serializes");
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
#[path = "session_policy_write_tests.rs"]
mod tests;
