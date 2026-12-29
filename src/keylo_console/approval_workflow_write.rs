//! Change the organization announcement approval workflow with receipts and audit.

use super::{
    approval_store::{self as store, ApprovalKind},
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::StepUpBinding,
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Clone, Copy)]
pub(super) enum Mutation<'a> {
    Draft(&'a str),
    Publish,
    Deactivate,
}

impl Mutation<'_> {
    fn action(self) -> &'static str {
        match self {
            Self::Draft(_) => "approval.workflow.draft",
            Self::Publish => "approval.workflow.publish",
            Self::Deactivate => "approval.workflow.deactivate",
        }
    }
}

pub(super) struct WorkflowChange<'a> {
    pub organization: &'a str,
    pub kind: ApprovalKind,
    pub mutation: Mutation<'a>,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl WorkflowChange<'_> {
    fn fingerprint(&self) -> String {
        let reviewer = match self.mutation {
            Mutation::Draft(id) => Some(id),
            _ => None,
        };
        let identity = (
            self.mutation.action(),
            self.organization,
            self.version,
            reviewer,
        );
        let bytes = match self.kind {
            ApprovalKind::AnnouncementPublish => serde_json::to_vec(&identity),
            ApprovalKind::AnnouncementArchive => serde_json::to_vec(&(self.kind, identity)),
        }
        .expect("workflow identity serializes");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.to_owned(),
            operation: self.mutation.action().to_owned(),
            target: self.kind.workflow_key().into(),
            content_digest: self.fingerprint(),
            version: self.version.to_owned(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &WorkflowChange<'_>,
) -> Result<Decision> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.organization),
        "organization.approvals.manage",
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
    let fingerprint = input.fingerprint();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: "organization.approvals.manage",
        fingerprint: &fingerprint,
    };
    let decision = decide(&mut access, token, input, &ctx).await?;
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
    input: &WorkflowChange<'_>,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    match operations::claim(&mut access.tx, ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    let current = store::workflow(&mut access.tx, input.organization, input.kind).await?;
    if store::workflow_etag(input.organization, input.kind, current.revision) != input.version {
        return failure(
            access,
            input,
            ctx,
            412,
            "version_conflict",
            "审批流程已变化，请刷新。",
        )
        .await;
    }
    let reviewer = match input.mutation {
        Mutation::Draft(id) => Some(id),
        Mutation::Publish => match current.draft.as_ref() {
            Some(draft) => Some(draft.reviewer_member_id.as_str()),
            None => {
                return failure(
                    access,
                    input,
                    ctx,
                    409,
                    "approval_draft_required",
                    "请先保存审批流程草稿。",
                )
                .await
            }
        },
        Mutation::Deactivate if current.active.is_none() => {
            return failure(
                access,
                input,
                ctx,
                409,
                "approval_workflow_inactive",
                "审批流程尚未启用。",
            )
            .await;
        }
        Mutation::Deactivate => None,
    };
    if let Some(reviewer) = reviewer {
        if !store::reviewer(&mut access.tx, input.organization, reviewer).await? {
            return failure(
                access,
                input,
                ctx,
                409,
                "reviewer_unavailable",
                "指定审批人不可用。",
            )
            .await;
        }
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let view = match input.mutation {
        Mutation::Draft(id) => {
            store::save_draft(&mut access.tx, input.organization, input.kind, id).await?
        }
        Mutation::Publish => {
            store::publish_workflow(
                &mut access.tx,
                input.organization,
                input.kind,
                reviewer.expect("validated draft"),
            )
            .await?
        }
        Mutation::Deactivate => {
            store::deactivate_workflow(&mut access.tx, input.organization, input.kind).await?
        }
    };
    let response = StoredResponse {
        status: 200,
        body: serde_json::to_value(&view)?,
        etag: Some(store::workflow_etag(
            input.organization,
            input.kind,
            view.revision,
        )),
    };
    finish(access, input, ctx, &response).await?;
    Ok(Decision::Response(response))
}

async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    input: &WorkflowChange<'_>,
    ctx: &OperationContext<'_>,
    response: &StoredResponse,
) -> Result<()> {
    let event = BusinessEvent {
        action: input.mutation.action(),
        target_type: "approval_workflow",
        target_id: input.kind.workflow_key(),
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, ctx, &event, response).await
}

async fn failure(
    access: &mut business_write::BusinessAccess<'_>,
    input: &WorkflowChange<'_>,
    ctx: &OperationContext<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code": code, "message": message, "request_id": input.request_id}),
        etag: None,
    };
    finish(access, input, ctx, &response).await?;
    Ok(Decision::Response(response))
}
