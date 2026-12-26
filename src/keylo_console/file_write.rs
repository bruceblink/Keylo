//! Create an organization file and save its receipt and audit in one transaction.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    file_input::FileInput,
    file_store,
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::StepUpBinding,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

pub(super) struct FileCreate<'a> {
    pub organization: &'a str,
    pub input: &'a FileInput,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl FileCreate<'_> {
    fn fingerprint(&self) -> String {
        let content_digest = hex::encode(Sha256::digest(&self.input.content));
        let bytes = serde_json::to_vec(&(
            "file.create",
            self.organization,
            &self.input.name,
            &self.input.media_type,
            content_digest,
        ))
        .expect("file identity serializes");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.to_owned(),
            operation: "file.create".into(),
            target: "new".into(),
            content_digest: self.fingerprint(),
            version: String::new(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

pub(super) async fn create(
    pool: &PgPool,
    token: &str,
    input: &FileCreate<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.organization),
        "organization.files.write",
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
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: "organization.files.write",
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
    input: &FileCreate<'_>,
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
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let file = file_store::insert(&mut access.tx, input.organization, input.input).await?;
    let response = StoredResponse {
        status: 201,
        body: serde_json::to_value(&file)?,
        etag: None,
    };
    let event = BusinessEvent {
        action: "file.create",
        target_type: "file",
        target_id: &file.id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, ctx, &event, &response).await?;
    Ok(Decision::Response(response))
}
