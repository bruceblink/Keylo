//! Serialize approval changes with organization writes and save their receipts.

use super::{
    announcement_store, approval_execute,
    approval_store::{self, ApprovalKind, ApprovalRow, NewApproval},
    business_request::WriteDecision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope},
    operations::{self, Claim, OperationContext, StoredResponse},
    sessions,
    step_up::StepUpBinding,
};
use anyhow::Result;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Vote {
    Approve,
    Reject,
}

#[derive(Clone, Copy)]
pub(super) enum Mutation<'a> {
    Submit(ApprovalKind),
    Decide(Vote, Option<&'a str>),
    Withdraw,
    Execute,
}

pub(super) struct Change<'a> {
    pub organization: &'a str,
    pub target: &'a str,
    pub version: &'a str,
    pub mutation: Mutation<'a>,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl Change<'_> {
    fn action(&self) -> &'static str {
        match self.mutation {
            Mutation::Submit(_) => "approval.submit",
            Mutation::Decide(Vote::Approve, _) => "approval.approve",
            Mutation::Decide(Vote::Reject, _) => "approval.reject",
            Mutation::Withdraw => "approval.withdraw",
            Mutation::Execute => "approval.execute",
        }
    }

    fn permission(&self) -> &'static str {
        match self.mutation {
            Mutation::Submit(_) | Mutation::Execute => "organization.announcements.publish",
            Mutation::Decide(..) => "organization.approvals.review",
            Mutation::Withdraw => "organization.announcements.read",
        }
    }

    fn fingerprint(&self) -> String {
        let comment = match self.mutation {
            Mutation::Decide(_, comment) => comment,
            _ => None,
        };
        let identity = (
            self.action(),
            self.organization,
            self.target,
            self.version,
            comment,
        );
        let bytes = match self.mutation {
            Mutation::Submit(kind @ ApprovalKind::AnnouncementArchive) => {
                serde_json::to_vec(&(kind, identity))
            }
            _ => serde_json::to_vec(&identity),
        }
        .expect("approval change serializes");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.to_owned(),
            operation: self.action().to_owned(),
            target: self.target.to_owned(),
            version: self.version.to_owned(),
            content_digest: self.fingerprint(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

pub(super) enum Outcome {
    Write(WriteDecision),
    Problem(StatusCode, &'static str, &'static str),
}

fn conflict(code: &'static str, message: &'static str) -> Outcome {
    Outcome::Problem(StatusCode::CONFLICT, code, message)
}

fn version_conflict() -> Outcome {
    Outcome::Problem(
        StatusCode::PRECONDITION_FAILED,
        "version_conflict",
        "记录已变化，请刷新。",
    )
}

pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &Change<'_>,
    binding: &BusinessBinding,
) -> Result<Outcome> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.organization),
        input.permission(),
    )
    .await?
    {
        Ok(access) => access,
        Err(error) => {
            return Ok(Outcome::Write(match error {
                business_write::BusinessAccessError::Unauthenticated => {
                    WriteDecision::Unauthenticated
                }
                business_write::BusinessAccessError::NotFound => WriteDecision::NotFound,
                business_write::BusinessAccessError::Forbidden => WriteDecision::Forbidden,
            }))
        }
    };
    let permissions = sessions::organization_permissions(
        &mut access.tx,
        &access.session.principal_id,
        input.organization,
    )
    .await?;
    if !permissions
        .iter()
        .any(|p| p == "organization.announcements.read")
    {
        return Ok(Outcome::Write(WriteDecision::Forbidden));
    }
    let actor = access.session.user_id.clone();
    let fingerprint = input.fingerprint();
    let context = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: input.permission(),
        fingerprint: &fingerprint,
    };
    let result = decide(&mut access, token, input, binding, &context).await?;
    if matches!(result, Outcome::Write(WriteDecision::Response(_))) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(result)
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &Change<'_>,
    binding: &BusinessBinding,
    context: &OperationContext<'_>,
) -> Result<Outcome> {
    match operations::claim(&mut access.tx, context).await? {
        Claim::Replay(response) => return Ok(Outcome::Write(WriteDecision::Response(response))),
        Claim::Conflict => return Ok(Outcome::Write(WriteDecision::Conflict)),
        Claim::Processing => return Ok(Outcome::Write(WriteDecision::Processing)),
        Claim::Expired => return Ok(Outcome::Write(WriteDecision::Expired)),
        Claim::New => {}
    }
    if let Mutation::Submit(kind) = input.mutation {
        return submit(access, token, input, binding, context, kind).await;
    }
    let Some(row) =
        approval_store::request(&mut access.tx, input.organization, input.target, true).await?
    else {
        return Ok(Outcome::Write(WriteDecision::NotFound));
    };
    let actor = &access.session.user_id;
    let principal = &access.session.principal_id;
    let allowed = match input.mutation {
        Mutation::Decide(..) => row.reviewer_member_id == *principal && row.requester_id != *actor,
        Mutation::Withdraw | Mutation::Execute => row.requester_id == *actor,
        Mutation::Submit(_) => unreachable!(),
    };
    if !allowed {
        return Ok(Outcome::Write(WriteDecision::NotFound));
    }
    if approval_store::etag(input.organization, &row) != input.version {
        return Ok(version_conflict());
    }
    if approval_store::expired(&mut access.tx, &row).await?
        && !matches!(input.mutation, Mutation::Execute)
    {
        return Ok(conflict("approval_expired", "审批已过期。"));
    }
    let valid = match input.mutation {
        Mutation::Decide(..) | Mutation::Withdraw => row.state == "pending",
        Mutation::Execute => row.state == "approved" && row.execution_status == "not_started",
        Mutation::Submit(_) => false,
    };
    if !valid {
        return Ok(conflict(
            "invalid_approval_state",
            "当前审批状态不允许此操作。",
        ));
    }
    if !matches!(input.mutation, Mutation::Withdraw) {
        match business_write::check_step_up(access, token, binding, input.proof).await? {
            business_write::StepUpDecision::Ready => {}
            business_write::StepUpDecision::Required => {
                return Ok(Outcome::Write(WriteDecision::StepUp))
            }
            business_write::StepUpDecision::Forbidden => {
                return Ok(Outcome::Write(WriteDecision::Forbidden))
            }
            business_write::StepUpDecision::Unavailable => {
                return Ok(Outcome::Write(WriteDecision::Unavailable))
            }
        }
    }
    match input.mutation {
        Mutation::Decide(vote, comment) => {
            let state = match vote {
                Vote::Approve => "approved",
                Vote::Reject => "rejected",
            };
            transition(access, input, context, &row, state, comment).await
        }
        Mutation::Withdraw => transition(access, input, context, &row, "withdrawn", None).await,
        Mutation::Execute => approval_execute::execute(access, input, context, &row).await,
        Mutation::Submit(_) => unreachable!(),
    }
}

async fn submit(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &Change<'_>,
    binding: &BusinessBinding,
    context: &OperationContext<'_>,
    kind: ApprovalKind,
) -> Result<Outcome> {
    let scope = BusinessScope::Organization(input.organization);
    let Some(announcement) =
        announcement_store::load(&mut access.tx, scope, input.target, true).await?
    else {
        return Ok(Outcome::Write(WriteDecision::NotFound));
    };
    if announcement.etag(scope) != input.version {
        return Ok(version_conflict());
    }
    if !kind.permits(&announcement.status) {
        return Ok(conflict("invalid_transition", "当前状态不允许此操作。"));
    }
    let deadline = match kind {
        ApprovalKind::AnnouncementPublish => announcement.ends_at,
        ApprovalKind::AnnouncementArchive => None,
    };
    if announcement_store::expired(&mut access.tx, deadline).await? {
        return Ok(conflict("announcement_expired", "公告已过期。"));
    }
    let Some(workflow) = approval_store::active(&mut access.tx, input.organization, kind).await?
    else {
        return Ok(conflict(
            "approval_workflow_inactive",
            "公告审批流程尚未启用。",
        ));
    };
    let Some(member) = approval_store::member_id(
        &mut access.tx,
        input.organization,
        &access.session.principal_id,
    )
    .await?
    else {
        return Ok(Outcome::Write(WriteDecision::Forbidden));
    };
    if member == workflow.reviewer_member_id
        || !approval_store::reviewer(
            &mut access.tx,
            input.organization,
            &workflow.reviewer_member_id,
        )
        .await?
    {
        return Ok(conflict("reviewer_unavailable", "审批人不可用。"));
    }
    if approval_store::in_flight(
        &mut access.tx,
        input.organization,
        kind,
        input.target,
        announcement.version,
    )
    .await?
    {
        return Ok(conflict(
            "approval_already_exists",
            "该公告版本已有在途审批。",
        ));
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        business_write::StepUpDecision::Ready => {}
        business_write::StepUpDecision::Required => {
            return Ok(Outcome::Write(WriteDecision::StepUp))
        }
        business_write::StepUpDecision::Forbidden => {
            return Ok(Outcome::Write(WriteDecision::Forbidden))
        }
        business_write::StepUpDecision::Unavailable => {
            return Ok(Outcome::Write(WriteDecision::Unavailable))
        }
    }
    let snapshot = serde_json::to_value(announcement.view(scope))?;
    let row = approval_store::insert(
        &mut access.tx,
        NewApproval {
            id: &Uuid::new_v4().to_string(),
            organization: input.organization,
            kind,
            workflow_version: workflow.version,
            reviewer_member_id: &workflow.reviewer_member_id,
            requester_id: context.actor_id,
            requester_member_id: &member,
            announcement_id: input.target,
            announcement_version: announcement.version,
            snapshot: &snapshot,
            expires_at: deadline,
        },
    )
    .await?;
    finish(access, context, input, &row, 201).await
}

async fn transition(
    access: &mut business_write::BusinessAccess<'_>,
    input: &Change<'_>,
    context: &OperationContext<'_>,
    row: &ApprovalRow,
    state: &str,
    comment: Option<&str>,
) -> Result<Outcome> {
    let Some(updated) = approval_store::transition(
        &mut access.tx,
        input.organization,
        row,
        state,
        "not_started",
        None,
        comment,
    )
    .await?
    else {
        return Ok(version_conflict());
    };
    finish(access, context, input, &updated, 200).await
}

pub(super) async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    context: &OperationContext<'_>,
    input: &Change<'_>,
    row: &ApprovalRow,
    status: u16,
) -> Result<Outcome> {
    let response = StoredResponse {
        status,
        body: serde_json::to_value(row.view())?,
        etag: Some(approval_store::etag(input.organization, row)),
    };
    let event = BusinessEvent {
        action: input.action(),
        target_type: "approval",
        target_id: &row.id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(Outcome::Write(WriteDecision::Response(response)))
}
