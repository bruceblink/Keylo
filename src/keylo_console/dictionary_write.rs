//! Dictionary writes, audit and operation results share one transaction.

use super::{input::Dictionary, store, DictionaryScope};
use crate::keylo_console::{
    audit,
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::{PlatformStepUpBinding, StepUpBinding},
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

pub(crate) struct ChangeInput<'a> {
    pub scope: DictionaryScope<'a>,
    pub dictionary: &'a Dictionary,
    pub version: Option<&'a str>,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl ChangeInput<'_> {
    fn action(&self) -> &'static str {
        if self.version.is_some() {
            "dictionary.replace"
        } else {
            "dictionary.create"
        }
    }

    fn permission(&self) -> &'static str {
        match self.scope {
            DictionaryScope::Platform => "platform.dictionaries.write",
            DictionaryScope::Organization(_) => "organization.dictionaries.write",
        }
    }

    fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(&(
            self.action(),
            self.scope.organization_id(),
            self.version,
            self.dictionary,
        ))
        .expect("dictionary serializes");
        hex::encode(Sha256::digest(bytes))
    }

    /// Bind verification to the exact scope, target, content, version and key.
    pub(crate) fn binding(&self) -> BusinessBinding {
        let operation = self.action().to_owned();
        let target = self.dictionary.code.clone();
        let content_digest = self.fingerprint();
        let version = self.version.unwrap_or_default().to_owned();
        let idempotency_key = self.operation.to_owned();
        match self.scope {
            DictionaryScope::Platform => BusinessBinding::Platform(PlatformStepUpBinding {
                operation,
                target,
                content_digest,
                version,
                idempotency_key,
            }),
            DictionaryScope::Organization(org) => BusinessBinding::Organization(StepUpBinding {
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

pub(crate) async fn change(
    pool: &PgPool,
    token: &str,
    input: &ChangeInput<'_>,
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
    input: &ChangeInput<'_>,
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
    let code = &input.dictionary.code;
    let current = store::load(&mut access.tx, input.scope, code).await?;
    if let Some(version) = input.version {
        let Some(current) = current else {
            return Ok(Decision::NotFound);
        };
        if store::etag(input.scope, code, current.version) != version {
            return failure(
                &mut access.tx,
                ctx,
                input,
                412,
                "version_conflict",
                "字典已变化，请刷新。",
            )
            .await;
        }
    } else if current.is_some() {
        return failure(
            &mut access.tx,
            ctx,
            input,
            409,
            "duplicate_code",
            "字典代码已存在。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let (status, version) = if input.version.is_some() {
        (
            200,
            store::replace(&mut access.tx, input.scope, input.dictionary).await?,
        )
    } else {
        if !store::insert(&mut access.tx, input.scope, input.dictionary).await? {
            return failure(
                &mut access.tx,
                ctx,
                input,
                409,
                "duplicate_code",
                "字典代码已存在。",
            )
            .await;
        }
        (201, 1)
    };
    let response = StoredResponse {
        status,
        body: serde_json::to_value(input.dictionary)?,
        etag: Some(store::etag(input.scope, code, version)),
    };
    let event = audit::record_business(
        &mut access.tx,
        ctx,
        input.action(),
        "dictionary",
        code,
        input.request_id,
        "success",
    )
    .await?;
    operations::complete(&mut access.tx, ctx, code, &event, &response).await?;
    Ok(Decision::Response(response))
}

async fn failure(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    input: &ChangeInput<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code":code, "message":message, "request_id":input.request_id}),
        etag: None,
    };
    let event = audit::record_business(
        tx,
        ctx,
        input.action(),
        "dictionary",
        &input.dictionary.code,
        input.request_id,
        "failed",
    )
    .await?;
    operations::fail(tx, ctx, &event, &response).await?;
    Ok(Decision::Response(response))
}
