//! Create an invitation before sending its credential exactly once.
//!
//! A pending invitation cannot be accepted. Delivery happens after the first
//! commit. A crash or failed final commit leaves the receipt pending for review.

use super::{
    audit, browser,
    invitation_create_input::fingerprint,
    operations::{self, Claim, OperationContext, StoredResponse},
    organization_write::{self, WriteAccess, WriteAccessError},
    sessions,
    step_up::{self, StepUpBinding},
};
use crate::db;
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub(super) const PERMISSION: &str = "organization.invitations.create";

pub(super) struct CreateInput<'a> {
    pub organization: &'a str,
    pub recipient: &'a str,
    pub operation: &'a str,
    pub proof: Option<&'a str>,
}

impl CreateInput<'_> {
    pub fn binding(&self) -> StepUpBinding {
        StepUpBinding {
            organization_id: self.organization.into(),
            operation: "invitation.create".into(),
            target: self.recipient.into(),
            content_digest: fingerprint(self.organization, self.recipient),
            version: String::new(),
            idempotency_key: self.operation.into(),
        }
    }
}

pub(super) enum Decision {
    Ready(Pending),
    Replay(StoredResponse),
    Unauthenticated,
    NotFound,
    Forbidden,
    Conflict,
    Processing,
    Expired,
    StepUp,
    Unavailable,
}

/// The credential exists only in memory until the mail provider receives it.
pub(super) struct Pending {
    pub id: String,
    pub recipient: String,
    pub credential: String,
    pub organization_name: String,
    expires_at: DateTime<Utc>,
    organization: String,
    actor: String,
    principal: String,
    operation: String,
    fingerprint: String,
}

#[derive(Serialize)]
struct Invitation {
    id: String,
    recipient: String,
    expires_at: DateTime<Utc>,
    delivery_status: &'static str,
}

/// Serialize against other invitations and recheck current authorization.
pub(super) async fn begin(pool: &PgPool, token: &str, input: &CreateInput<'_>) -> Result<Decision> {
    let mut access =
        match organization_write::authorize(pool, token, input.organization, PERMISSION).await? {
            Ok(access) => access,
            Err(WriteAccessError::Unauthenticated) => return Ok(Decision::Unauthenticated),
            Err(WriteAccessError::NotFound) => return Ok(Decision::NotFound),
            Err(WriteAccessError::Forbidden) => return Ok(Decision::Forbidden),
        };
    let decision = prepare(&mut access, token, input).await?;
    if matches!(decision, Decision::Ready(_)) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(decision)
}

async fn prepare(
    access: &mut WriteAccess<'_>,
    token: &str,
    input: &CreateInput<'_>,
) -> Result<Decision> {
    // External customers can only join active customer organizations.
    let organization_name: Option<String> = sqlx::query_scalar(
        "SELECT o.name FROM organizations o JOIN tenants t ON t.id = o.tenant_id
         WHERE o.id = $1 AND o.kind = 'customer' AND o.status = 'active' AND t.status = 'active'",
    )
    .bind(input.organization)
    .fetch_one(&mut *access.tx)
    .await?;
    let Some(organization_name) = organization_name else {
        return Ok(Decision::NotFound);
    };
    let digest = fingerprint(input.organization, input.recipient);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &access.session.user_id,
        permission: PERMISSION,
        fingerprint: &digest,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::New => {}
        Claim::Replay(response) => return Ok(Decision::Replay(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
    }
    if access.unsupported_factor {
        return Ok(Decision::Unavailable);
    }
    if access.totp_enabled && input.proof.is_none() {
        return Ok(Decision::StepUp);
    }
    if let Some(proof) = input.proof {
        if !access.totp_enabled
            || !step_up::consume_in_transaction(&mut access.tx, token, &input.binding(), proof)
                .await?
        {
            return Ok(Decision::Forbidden);
        }
    }
    let credential = browser::random_token();
    let id = Uuid::new_v4().to_string();
    let expires_at = insert(
        &mut access.tx,
        input,
        &id,
        &credential,
        &access.session.user_id,
    )
    .await?;
    Ok(Decision::Ready(Pending {
        id,
        recipient: input.recipient.into(),
        credential,
        organization_name,
        expires_at,
        organization: input.organization.into(),
        actor: access.session.user_id.clone(),
        principal: access.session.principal_id.clone(),
        operation: input.operation.into(),
        fingerprint: digest,
    }))
}

/// Revoke previous credentials and create the new pending invitation atomically.
async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    input: &CreateInput<'_>,
    id: &str,
    credential: &str,
    actor: &str,
) -> Result<DateTime<Utc>> {
    sqlx::query(
        "UPDATE console_organization_invitations SET revoked_at = clock_timestamp()
         WHERE organization_id = $1 AND recipient = $2 AND revoked_at IS NULL AND accepted_at IS NULL
           AND tenant_id = current_setting('keylo.tenant_id', true)",
    )
    .bind(input.organization)
    .bind(input.recipient)
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar(
        "INSERT INTO console_organization_invitations
            (id, tenant_id, organization_id, recipient, credential_hash, created_by)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5)
         RETURNING expires_at",
    )
    .bind(id)
    .bind(input.organization)
    .bind(input.recipient)
    .bind(browser::token_digest(credential))
    .bind(actor)
    .fetch_one(&mut **tx)
    .await?)
}

/// Save the delivery outcome and its audit event with the original receipt.
pub(super) async fn finish(
    pool: &PgPool,
    pending: &Pending,
    delivery: &'static str,
    request_id: &str,
) -> Result<StoredResponse> {
    let mut tx = pool.begin().await?;
    // Serialize with organization changes and recheck permission before activation.
    // If access was revoked during delivery, leave the invitation pending.
    db::set_global_scope(&mut tx).await?;
    let organization: Option<String> = sqlx::query_scalar(
        "SELECT id FROM organizations WHERE id = $1 AND kind = 'customer' AND status = 'active'
         FOR NO KEY UPDATE",
    )
    .bind(&pending.organization)
    .fetch_optional(&mut *tx)
    .await?;
    ensure!(organization.is_some(), "organization is no longer eligible");
    db::set_tenant_context_for_organization(&mut tx, &pending.principal, &pending.organization)
        .await?;
    let permissions =
        sessions::organization_permissions(&mut tx, &pending.principal, &pending.organization)
            .await?;
    ensure!(
        permissions.iter().any(|p| p == PERMISSION),
        "invitation permission revoked"
    );
    let updated = sqlx::query(
        "UPDATE console_organization_invitations SET delivery_status = $3
         WHERE id = $1 AND organization_id = $2 AND delivery_status = 'pending'
           AND tenant_id = current_setting('keylo.tenant_id', true)",
    )
    .bind(&pending.id)
    .bind(&pending.organization)
    .bind(delivery)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    ensure!(updated == 1, "invitation was not pending");
    let ctx = OperationContext {
        operation_id: &pending.operation,
        organization_id: Some(&pending.organization),
        actor_id: &pending.actor,
        permission: PERMISSION,
        fingerprint: &pending.fingerprint,
    };
    let event = audit::record_invitation(
        &mut tx,
        &ctx,
        &pending.id,
        request_id,
        "invitation.create",
        if delivery == "sent" {
            "success"
        } else {
            "failed"
        },
    )
    .await?;
    let response = StoredResponse {
        status: 201,
        body: serde_json::to_value(Invitation {
            id: pending.id.clone(),
            recipient: pending.recipient.clone(),
            expires_at: pending.expires_at,
            delivery_status: delivery,
        })?,
        etag: None,
    };
    operations::complete(&mut tx, &ctx, &pending.id, &event, &response).await?;
    tx.commit().await?;
    tracing::info!(
        request_id,
        invitation_id = %pending.id,
        organization_id = %pending.organization,
        delivery_status = delivery,
        "Console invitation delivery recorded"
    );
    Ok(response)
}
