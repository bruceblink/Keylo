//! Delete an unreferenced organization file with a receipt and audit event.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    file_store,
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::StepUpBinding,
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

pub(super) struct DeleteFile<'a> {
    pub organization: &'a str,
    pub file: &'a str,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl DeleteFile<'_> {
    fn fingerprint(&self) -> String {
        let bytes =
            serde_json::to_vec(&("file.delete", self.organization, self.file, self.version))
                .expect("file deletion identity serializes");
        hex::encode(Sha256::digest(bytes))
    }

    /// Bind verification to the file, its version and the original operation.
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.to_owned(),
            operation: "file.delete".into(),
            target: self.file.to_owned(),
            content_digest: self.fingerprint(),
            version: self.version.to_owned(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

pub(super) async fn delete(
    pool: &PgPool,
    token: &str,
    input: &DeleteFile<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.organization),
        "organization.files.delete",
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
    let fingerprint = input.fingerprint();
    let actor = access.session.user_id.clone();
    let context = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: "organization.files.delete",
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
    input: &DeleteFile<'_>,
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
    if !file_store::lock(&mut access.tx, input.organization, input.file).await? {
        return Ok(Decision::NotFound);
    }
    if file_store::etag(input.organization, input.file) != input.version {
        return failure(
            &mut access.tx,
            context,
            input,
            412,
            "version_conflict",
            "文件已变化，请刷新。",
        )
        .await;
    }
    if file_store::referenced(&mut access.tx, input.organization, input.file).await? {
        return failure(
            &mut access.tx,
            context,
            input,
            409,
            "file_in_use",
            "文件已被字典任务引用。",
        )
        .await;
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    file_store::delete(&mut access.tx, input.organization, input.file).await?;
    let response = StoredResponse {
        status: 200,
        body: json!({"id": input.file, "deleted": true}),
        etag: None,
    };
    let event = BusinessEvent {
        action: "file.delete",
        target_type: "file",
        target_id: input.file,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(Decision::Response(response))
}

async fn failure(
    tx: &mut Transaction<'_, Postgres>,
    context: &OperationContext<'_>,
    input: &DeleteFile<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code": code, "message": message, "request_id": input.request_id}),
        etag: None,
    };
    let event = BusinessEvent {
        action: "file.delete",
        target_type: "file",
        target_id: input.file,
        request_id: input.request_id,
    };
    business_write::finish(tx, context, &event, &response).await?;
    Ok(Decision::Response(response))
}
