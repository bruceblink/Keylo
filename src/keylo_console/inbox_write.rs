//! Commit a personal inbox state change, its audit record and receipt together.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessEvent},
    inbox::State,
    inbox_store::{self, Access},
    operations::{self, Claim, OperationContext, StoredResponse},
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};

pub(super) const PERMISSION: &str = "inbox.state.write";

pub(super) struct Change<'a> {
    pub id: &'a str,
    pub state: &'a State,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
}

pub(super) async fn replace(access: &mut Access<'_>, input: &Change<'_>) -> Result<Decision> {
    // Check current visibility even on replay. A receipt must not revive access.
    let Some(current) = inbox_store::get(access, input.id).await? else {
        return Ok(Decision::NotFound);
    };
    let user = access.session.user_id.clone();
    let bytes = serde_json::to_vec(&(
        "inbox.state.replace",
        &user,
        &access.session.organization_id,
        input.id,
        input.version,
        input.state,
    ))?;
    let fingerprint = hex::encode(Sha256::digest(bytes));
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &user,
        permission: PERMISSION,
        fingerprint: &fingerprint,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    let response = if current.etag() != input.version {
        StoredResponse {
            status: 412,
            body: json!({"code":"version_conflict","message":"消息状态已变化，请重新核对。","request_id":input.request_id}),
            etag: None,
        }
    } else {
        if current.read_at.is_some() != input.state.read || current.starred != input.state.starred {
            inbox_store::update(access, input.id, input.state).await?;
        }
        let Some(updated) = inbox_store::get(access, input.id).await? else {
            return Ok(Decision::NotFound);
        };
        StoredResponse {
            status: 200,
            body: updated.state(),
            etag: Some(updated.etag()),
        }
    };
    let event = BusinessEvent {
        action: "inbox.state.replace",
        target_type: "inbox_message",
        target_id: input.id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, &ctx, &event, &response).await?;
    Ok(Decision::Response(response))
}
