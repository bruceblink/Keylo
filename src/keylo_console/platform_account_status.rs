//! Change a global account status with current permissions and a durable receipt.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    platform_account_guard::{self, GuardResult},
    platform_accounts, sessions,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Active,
    Disabled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusUpdate {
    status: Status,
}

impl StatusUpdate {
    fn active(&self) -> bool {
        matches!(self.status, Status::Active)
    }

    fn action(&self) -> &'static str {
        match self.status {
            Status::Active => "account.enable",
            Status::Disabled => "account.disable",
        }
    }
}

pub(super) fn fingerprint(user_id: &str, update: &StatusUpdate, version: &str) -> String {
    let bytes = serde_json::to_vec(&(update.action(), user_id, update.status, version))
        .expect("account status serializes");
    hex::encode(Sha256::digest(bytes))
}

pub(super) struct StatusChange<'a> {
    pub user_id: &'a str,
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
            target: self.user_id.to_owned(),
            content_digest: fingerprint(self.user_id, self.update, self.version),
            version: self.version.to_owned(),
            idempotency_key: self.operation.to_owned(),
        })
    }

    fn event(&self) -> BusinessEvent<'_> {
        BusinessEvent {
            action: self.update.action(),
            target_type: "account",
            target_id: self.user_id,
            request_id: self.request_id,
        }
    }
}

/// Authorization, status, audit and receipt share one transaction.
pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &StatusChange<'_>,
    binding: &BusinessBinding,
    login: sessions::LoginPolicy,
) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Platform,
        "platform.accounts.write",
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
    let actor = access.session.user_id.clone();
    let digest = fingerprint(input.user_id, input.update, input.version);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: "platform.accounts.write",
        fingerprint: &digest,
    };
    let decision = decide(&mut access, token, input, binding, login, &ctx).await?;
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
    input: &StatusChange<'_>,
    binding: &BusinessBinding,
    login: sessions::LoginPolicy,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    match operations::claim(&mut access.tx, ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    // The guard retains its locks until this transaction commits or rolls back.
    let guard =
        platform_account_guard::check(&mut access.tx, input.user_id, input.update.active(), login)
            .await?;
    let Some(current) = platform_accounts::get(&mut access.tx, input.user_id).await? else {
        return Ok(Decision::NotFound);
    };
    if current.etag() != input.version {
        return failure(
            access,
            ctx,
            input,
            412,
            "version_conflict",
            "账号已变化，请刷新。",
        )
        .await;
    }
    if !input.update.active() && access.session.user_id == input.user_id {
        return failure(
            access,
            ctx,
            input,
            409,
            "self_disable_forbidden",
            "不能停用当前账号。",
        )
        .await;
    }
    let conflict = match guard {
        GuardResult::Ready => None,
        GuardResult::Unchanged => Some(("invalid_transition", "账号状态未变化。")),
        GuardResult::NotFound => return Ok(Decision::NotFound),
        GuardResult::LastAdmin => Some(("last_admin", "必须保留至少一名可登录的组织管理员。")),
        GuardResult::LastPlatformAdmin => Some((
            "last_platform_admin",
            "必须保留至少一名可登录的平台管理员。",
        )),
    };
    if let Some((code, message)) = conflict {
        return failure(access, ctx, input, 409, code, message).await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    platform_account_guard::apply(&mut access.tx, input.user_id, input.update.active()).await?;
    let updated = platform_accounts::get(&mut access.tx, input.user_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("updated account disappeared"))?;
    let response = StoredResponse {
        status: 200,
        etag: Some(updated.etag()),
        body: serde_json::to_value(updated)?,
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

async fn failure(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &StatusChange<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code":code,"message":message,"request_id":input.request_id}),
        etag: None,
    };
    business_write::finish(&mut access.tx, ctx, &input.event(), &response).await?;
    Ok(Decision::Response(response))
}

#[cfg(test)]
#[path = "platform_account_status_tests.rs"]
mod tests;
