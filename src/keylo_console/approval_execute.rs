//! Publish an approved announcement and record both outcomes in one transaction.

use super::{
    announcement_input::AnnouncementStatus,
    announcement_store,
    approval_store::{self, ApprovalRow},
    approval_write::{self, Change, Outcome},
    business_request::WriteDecision,
    business_write::{self, BusinessAccess, BusinessEvent, BusinessScope},
    operations::{self, Claim, OperationContext, StoredResponse},
};
use anyhow::{ensure, Result};
use serde_json::json;
use uuid::Uuid;

pub(super) async fn execute(
    access: &mut BusinessAccess<'_>,
    input: &Change<'_>,
    context: &OperationContext<'_>,
    approval: &ApprovalRow,
) -> Result<Outcome> {
    if approval_store::expired(&mut access.tx, approval).await? {
        return failed(access, input, context, approval, "approval_expired").await;
    }
    let scope = BusinessScope::Organization(input.organization);
    let announcement =
        announcement_store::load(&mut access.tx, scope, &approval.announcement_id, true).await?;
    let Some(announcement) = announcement else {
        return failed(access, input, context, approval, "source_changed").await;
    };
    if announcement_store::expired(&mut access.tx, announcement.ends_at).await? {
        return failed(access, input, context, approval, "announcement_expired").await;
    }
    if announcement.version != approval.announcement_version
        || announcement.status != AnnouncementStatus::Draft.as_str()
    {
        return failed(access, input, context, approval, "source_changed").await;
    }
    announcement_store::set_status(
        &mut access.tx,
        scope,
        &approval.announcement_id,
        AnnouncementStatus::Published,
    )
    .await?;
    let published =
        announcement_store::load(&mut access.tx, scope, &approval.announcement_id, false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("published announcement disappeared"))?;
    let operation_id = Uuid::new_v4().simple().to_string();
    let publication = OperationContext {
        operation_id: &operation_id,
        organization_id: Some(input.organization),
        actor_id: context.actor_id,
        permission: "organization.announcements.publish",
        fingerprint: context.fingerprint,
    };
    ensure!(
        matches!(
            operations::claim(&mut access.tx, &publication).await?,
            Claim::New
        ),
        "could not reserve announcement publication"
    );
    let publication_response = StoredResponse {
        status: 200,
        body: serde_json::to_value(published.view(scope))?,
        etag: Some(published.etag(scope)),
    };
    let event = BusinessEvent {
        action: "announcement.publish",
        target_type: "announcement",
        target_id: &approval.announcement_id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, &publication, &event, &publication_response).await?;
    let updated = approval_store::transition(
        &mut access.tx,
        input.organization,
        approval,
        "approved",
        "succeeded",
        None,
        None,
    )
    .await?;
    let Some(updated) = updated else {
        anyhow::bail!("approval changed while publishing");
    };
    approval_write::finish(access, context, input, &updated, 200).await
}

async fn failed(
    access: &mut BusinessAccess<'_>,
    input: &Change<'_>,
    context: &OperationContext<'_>,
    approval: &ApprovalRow,
    reason: &str,
) -> Result<Outcome> {
    let updated = approval_store::transition(
        &mut access.tx,
        input.organization,
        approval,
        "approved",
        "failed",
        Some(reason),
        None,
    )
    .await?;
    ensure!(
        updated.is_some(),
        "approval changed while recording failure"
    );
    let message = match reason {
        "announcement_expired" => "公告已过期。",
        "approval_expired" => "审批已过期。",
        _ => "公告已变化，请重新提交审批。",
    };
    let response = StoredResponse {
        status: 409,
        body: json!({"code":reason, "message":message, "request_id":input.request_id}),
        etag: None,
    };
    let event = BusinessEvent {
        action: "approval.execute",
        target_type: "approval",
        target_id: &approval.id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(Outcome::Write(WriteDecision::Response(response)))
}
