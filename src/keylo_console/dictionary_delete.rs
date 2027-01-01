//! Delete disabled dictionaries while retaining their definitions and job history.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    dictionary,
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::{PlatformStepUpBinding, StepUpBinding},
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

pub(super) struct DeleteDictionary<'a> {
    pub scope: BusinessScope<'a>,
    pub code: &'a str,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl DeleteDictionary<'_> {
    pub fn permission(&self) -> &'static str {
        match self.scope {
            BusinessScope::Platform => "platform.dictionaries.delete",
            BusinessScope::Organization(_) => "organization.dictionaries.delete",
        }
    }

    fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(&(
            "dictionary.delete",
            self.scope.organization_id(),
            self.code,
            self.version,
        ))
        .expect("dictionary deletion identity serializes");
        hex::encode(Sha256::digest(bytes))
    }

    /// Bind verification to the scope, code, original version and operation.
    pub fn binding(&self) -> BusinessBinding {
        let operation = "dictionary.delete".to_owned();
        let target = self.code.to_owned();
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

pub(super) async fn delete(
    pool: &PgPool,
    token: &str,
    input: &DeleteDictionary<'_>,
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
    let actor = access.session.user_id.clone();
    let fingerprint = input.fingerprint();
    let context = OperationContext {
        operation_id: input.operation,
        organization_id: input.scope.organization_id(),
        actor_id: &actor,
        permission: input.permission(),
        fingerprint: &fingerprint,
    };
    let decision = decide(&mut access, token, input, binding, &context).await?;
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
    input: &DeleteDictionary<'_>,
    binding: &BusinessBinding,
    context: &OperationContext<'_>,
) -> Result<Decision> {
    match operations::claim(&mut access.tx, context).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    // Authorization holds the same scope lock used by writes and job workers.
    let Some(current) = dictionary::load(&mut access.tx, input.scope, input.code).await? else {
        return Ok(Decision::NotFound);
    };
    if dictionary::etag(input.scope, input.code, current.version) != input.version {
        return failure(
            &mut access.tx,
            context,
            input,
            412,
            "version_conflict",
            "字典已变化，请刷新。",
        )
        .await;
    }
    if current.into_dictionary().enabled {
        return failure(
            &mut access.tx,
            context,
            input,
            409,
            "dictionary_enabled",
            "请先停用字典。",
        )
        .await;
    }
    if let BusinessScope::Organization(org) = input.scope {
        if active_jobs(&mut access.tx, org, input.code).await? {
            return failure(
                &mut access.tx,
                context,
                input,
                409,
                "dictionary_in_use",
                "字典仍有待处理或处理中的任务。",
            )
            .await;
        }
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    mark_deleted(&mut access.tx, input.scope, input.code).await?;
    let response = StoredResponse {
        status: 200,
        body: json!({"code": input.code, "deleted": true}),
        etag: None,
    };
    let event = event(input);
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(Decision::Response(response))
}

fn event<'a>(input: &DeleteDictionary<'a>) -> BusinessEvent<'a> {
    BusinessEvent {
        action: "dictionary.delete",
        target_type: "dictionary",
        target_id: input.code,
        request_id: input.request_id,
    }
}

async fn failure(
    tx: &mut Transaction<'_, Postgres>,
    context: &OperationContext<'_>,
    input: &DeleteDictionary<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code":code, "message":message, "request_id":input.request_id}),
        etag: None,
    };
    business_write::finish(tx, context, &event(input), &response).await?;
    Ok(Decision::Response(response))
}

async fn active_jobs(tx: &mut Transaction<'_, Postgres>, org: &str, code: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM console_dictionary_jobs
         WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1
           AND dictionary_code = $2 AND status IN ('queued', 'running'))",
    )
    .bind(org)
    .bind(code)
    .fetch_one(&mut **tx)
    .await?)
}

/// Retain the code, definition and items for controlled recovery. Never reuse the code.
async fn mark_deleted(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    code: &str,
) -> Result<()> {
    let changed = match scope {
        BusinessScope::Platform => sqlx::query(
            "UPDATE console_dictionaries SET deleted_at = clock_timestamp(), version = version + 1
             WHERE scope_type = 'platform' AND scope_id = '' AND code = $1
               AND deleted_at IS NULL AND NOT enabled",
        )
        .bind(code)
        .execute(&mut **tx)
        .await?
        .rows_affected(),
        BusinessScope::Organization(org) => sqlx::query(
            "UPDATE console_dictionaries SET deleted_at = clock_timestamp(), version = version + 1
             WHERE scope_type = 'organization' AND scope_id = $1 AND code = $2
               AND tenant_id = current_setting('keylo.tenant_id')
               AND deleted_at IS NULL AND NOT enabled",
        )
        .bind(org)
        .bind(code)
        .execute(&mut **tx)
        .await?
        .rows_affected(),
    };
    anyhow::ensure!(
        changed == 1,
        "authorized disabled dictionary was not deleted"
    );
    Ok(())
}
