//! Announcement mutations, receipts and audits commit together.

use super::{
    announcement_input::{AnnouncementStatus, AnnouncementWrite},
    announcement_store,
    approval_store::{self, ApprovalKind},
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    sessions,
    step_up::{PlatformStepUpBinding, StepUpBinding},
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub(super) enum AnnouncementMutation<'a> {
    Create(&'a AnnouncementWrite),
    Replace(&'a str, &'a str, &'a AnnouncementWrite),
    Status(&'a str, &'a str, AnnouncementStatus),
}

pub(super) struct AnnouncementChange<'a> {
    pub scope: BusinessScope<'a>,
    pub mutation: AnnouncementMutation<'a>,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl AnnouncementChange<'_> {
    fn action(&self) -> &'static str {
        match self.mutation {
            AnnouncementMutation::Create(_) => "announcement.create",
            AnnouncementMutation::Replace(..) => "announcement.replace",
            AnnouncementMutation::Status(_, _, status) => match status {
                AnnouncementStatus::Published => "announcement.publish",
                AnnouncementStatus::Withdrawn => "announcement.withdraw",
                AnnouncementStatus::Draft => "announcement.reopen",
                AnnouncementStatus::Archived => "announcement.archive",
            },
        }
    }

    fn identity(&self) -> (&str, &str) {
        match self.mutation {
            AnnouncementMutation::Create(_) => ("new", ""),
            AnnouncementMutation::Replace(id, version, _)
            | AnnouncementMutation::Status(id, version, _) => (id, version),
        }
    }

    fn fingerprint(&self) -> String {
        let payload = match self.mutation {
            AnnouncementMutation::Create(data) | AnnouncementMutation::Replace(_, _, data) => {
                serde_json::to_value(data)
            }
            AnnouncementMutation::Status(_, _, status) => serde_json::to_value(status),
        }
        .expect("announcement serializes");
        let bytes = serde_json::to_vec(&(
            self.action(),
            self.scope.organization_id(),
            self.identity(),
            payload,
        ))
        .expect("announcement identity serializes");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        let (target, version) = self.identity();
        let operation = self.action().to_owned();
        let target = target.to_owned();
        let version = version.to_owned();
        let content_digest = self.fingerprint();
        let idempotency_key = self.operation.to_owned();
        match self.scope {
            BusinessScope::Platform => BusinessBinding::Platform(PlatformStepUpBinding {
                operation,
                target,
                version,
                content_digest,
                idempotency_key,
            }),
            BusinessScope::Organization(org) => BusinessBinding::Organization(StepUpBinding {
                organization_id: org.to_owned(),
                operation,
                target,
                version,
                content_digest,
                idempotency_key,
            }),
        }
    }

    fn permission(&self) -> &'static str {
        match (self.scope, &self.mutation) {
            (BusinessScope::Platform, AnnouncementMutation::Status(..)) => {
                "platform.announcements.publish"
            }
            (BusinessScope::Platform, _) => "platform.announcements.write",
            (BusinessScope::Organization(_), AnnouncementMutation::Status(..)) => {
                "organization.announcements.publish"
            }
            (BusinessScope::Organization(_), _) => "organization.announcements.write",
        }
    }
}

pub(super) async fn change(
    pool: &PgPool,
    token: &str,
    input: &AnnouncementChange<'_>,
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
    let permissions = match input.scope {
        BusinessScope::Platform => {
            sessions::platform_permissions(&mut access.tx, &access.session.user_id).await?
        }
        BusinessScope::Organization(org) => {
            sessions::organization_permissions(&mut access.tx, &access.session.principal_id, org)
                .await?
        }
    };
    let read = match input.scope {
        BusinessScope::Platform => "platform.announcements.read",
        BusinessScope::Organization(_) => "organization.announcements.read",
    };
    if !permissions.iter().any(|p| p == read) {
        return Ok(Decision::Forbidden);
    }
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
    input: &AnnouncementChange<'_>,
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
    let (target, version) = input.identity();
    if !matches!(input.mutation, AnnouncementMutation::Create(_)) {
        let Some(row) = announcement_store::load(&mut access.tx, input.scope, target, true).await?
        else {
            return Ok(Decision::NotFound);
        };
        if row.etag(input.scope) != version {
            return failure(
                access,
                ctx,
                input,
                target,
                412,
                "version_conflict",
                "公告已变化，请刷新。",
            )
            .await;
        }
        let status = AnnouncementStatus::parse(&row.status)
            .ok_or_else(|| anyhow::anyhow!("invalid announcement status"))?;
        let valid = match input.mutation {
            AnnouncementMutation::Replace(..) => status == AnnouncementStatus::Draft,
            AnnouncementMutation::Status(_, _, next) => status.permits(next),
            AnnouncementMutation::Create(_) => false,
        };
        if !valid {
            return failure(
                access,
                ctx,
                input,
                target,
                409,
                "invalid_transition",
                "当前状态不允许此操作。",
            )
            .await;
        }
        if matches!(
            input.mutation,
            AnnouncementMutation::Status(_, _, AnnouncementStatus::Published)
        ) && announcement_store::expired(&mut access.tx, row.ends_at).await?
        {
            return failure(
                access,
                ctx,
                input,
                target,
                409,
                "announcement_expired",
                "公告已过期。",
            )
            .await;
        }
        if let Some(kind) = required_approval(&mut access.tx, input, row.version).await? {
            let message = match kind {
                ApprovalKind::AnnouncementPublish => "请先提交公告发布审批。",
                ApprovalKind::AnnouncementArchive => "请先提交公告归档审批。",
            };
            return failure(
                access,
                ctx,
                input,
                target,
                409,
                "approval_required",
                message,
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
    let id = match input.mutation {
        AnnouncementMutation::Create(data) => {
            let id = Uuid::new_v4().to_string();
            announcement_store::insert(&mut access.tx, input.scope, &id, data).await?;
            id
        }
        AnnouncementMutation::Replace(id, _, data) => {
            announcement_store::replace(&mut access.tx, input.scope, id, data).await?;
            id.to_owned()
        }
        AnnouncementMutation::Status(id, _, status) => {
            announcement_store::set_status(&mut access.tx, input.scope, id, status).await?;
            id.to_owned()
        }
    };
    let row = announcement_store::load(&mut access.tx, input.scope, &id, false)
        .await?
        .ok_or_else(|| anyhow::anyhow!("announcement disappeared"))?;
    let status = if matches!(input.mutation, AnnouncementMutation::Create(_)) {
        201
    } else {
        200
    };
    let response = StoredResponse {
        status,
        body: serde_json::to_value(row.view(input.scope))?,
        etag: Some(row.etag(input.scope)),
    };
    finish(access, ctx, input, &id, &response).await?;
    Ok(Decision::Response(response))
}

/// Check the workflow and outstanding requests while holding the organization lock.
async fn required_approval(
    tx: &mut Transaction<'_, Postgres>,
    input: &AnnouncementChange<'_>,
    version: i64,
) -> anyhow::Result<Option<ApprovalKind>> {
    let (BusinessScope::Organization(org), AnnouncementMutation::Status(target, _, status)) =
        (input.scope, &input.mutation)
    else {
        return Ok(None);
    };
    let kind = match status {
        AnnouncementStatus::Published => ApprovalKind::AnnouncementPublish,
        AnnouncementStatus::Archived => ApprovalKind::AnnouncementArchive,
        _ => return Ok(None),
    };
    Ok(
        approval_store::requires_approval(tx, org, kind, target, version)
            .await?
            .then_some(kind),
    )
}

async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &AnnouncementChange<'_>,
    id: &str,
    response: &StoredResponse,
) -> Result<()> {
    let event = BusinessEvent {
        action: input.action(),
        target_type: "announcement",
        target_id: id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, ctx, &event, response).await
}

async fn failure(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &AnnouncementChange<'_>,
    id: &str,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code":code,"message":message,"request_id":input.request_id}),
        etag: None,
    };
    finish(access, ctx, input, id, &response).await?;
    Ok(Decision::Response(response))
}
