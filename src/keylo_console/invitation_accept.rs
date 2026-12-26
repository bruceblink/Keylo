//! Consume a delivered invitation and create a new ordinary organization member.

use super::{
    audit, browser, installation, operations,
    operations::{Claim, OperationContext, StoredResponse},
};
use crate::db;
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

const MEMBER_ROLE: &str = "keylo-console-org-member";
const PERMISSION: &str = "preauth.invitation.accept";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcceptInvitation {
    pub invitation_credential: String,
    pub username: String,
    pub password: String,
}

impl AcceptInvitation {
    pub fn validate_account(&self) -> Result<(), &'static str> {
        installation::validate_new_account(&self.username, &self.password)
    }
}

/// Only the canonical encoding of the 32-byte issued credential is accepted.
/// Keep its digest only, so the raw credential cannot reach SQL or logs.
pub(super) struct Credential(String);

impl Credential {
    pub fn parse(value: &str) -> Option<Self> {
        if value.len() != 43 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(bytes) != value {
            return None;
        }
        Some(Self(browser::token_digest(value)))
    }
}

#[derive(Serialize)]
pub(super) struct AcceptedInvitation {
    pub organization_id: String,
    pub member_id: String,
    pub user_id: String,
}

pub(super) enum AcceptError {
    Unavailable,
    AccountExists,
    ServiceUnavailable,
}

#[derive(FromRow)]
struct Invitation {
    id: String,
    organization_id: String,
    tenant_id: String,
    recipient: String,
}

/// Check before hashing to avoid costly work for invalid credentials. The
/// transaction checks all invitation conditions again after taking the locks.
pub(super) async fn accept(
    pool: &PgPool,
    credential: Credential,
    username: String,
    password: String,
    request_id: &str,
) -> Result<AcceptedInvitation, AcceptError> {
    if !installation::is_installed(pool)
        .await
        .map_err(|_| AcceptError::ServiceUnavailable)?
    {
        return Err(AcceptError::Unavailable);
    }
    let invitation = find_invitation(pool, &credential.0)
        .await
        .map_err(|_| AcceptError::ServiceUnavailable)?
        .ok_or(AcceptError::Unavailable)?;
    let hash = tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
        .await
        .map_err(|_| AcceptError::ServiceUnavailable)?
        .map_err(|_| AcceptError::ServiceUnavailable)?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| AcceptError::ServiceUnavailable)?;
    let result = consume(
        &mut tx,
        &credential.0,
        &invitation,
        &username,
        &hash,
        request_id,
    )
    .await;
    match result {
        Ok(Ok(accepted)) => {
            tx.commit()
                .await
                .map_err(|_| AcceptError::ServiceUnavailable)?;
            tracing::info!(request_id, organization_id = %accepted.organization_id,
                user_id = %accepted.user_id, "Console invitation accepted");
            Ok(accepted)
        }
        Ok(Err(error)) => {
            tx.rollback()
                .await
                .map_err(|_| AcceptError::ServiceUnavailable)?;
            Err(error)
        }
        Err(_) => {
            tracing::warn!(
                request_id,
                "Console invitation acceptance transaction failed"
            );
            Err(AcceptError::ServiceUnavailable)
        }
    }
}

const INVITATION_QUERY: &str = "SELECT i.id, i.organization_id, i.tenant_id, i.recipient
    FROM console_organization_invitations i
    JOIN organizations o ON o.id = i.organization_id AND o.tenant_id = i.tenant_id
    JOIN tenants t ON t.id = o.tenant_id
    WHERE i.credential_hash = $1 AND i.delivery_status = 'sent'
      AND i.revoked_at IS NULL AND i.accepted_at IS NULL
      AND i.expires_at > clock_timestamp()
      AND o.kind = 'customer' AND o.status = 'active' AND t.status = 'active'";

async fn find_invitation(pool: &PgPool, digest: &str) -> Result<Option<Invitation>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let invitation = sqlx::query_as(INVITATION_QUERY)
        .bind(digest)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(invitation)
}

/// Lock the organization before the invitation, matching invitation creation.
/// The final conditional update rejects expiry while waiting for other locks.
async fn consume(
    tx: &mut Transaction<'_, Postgres>,
    digest: &str,
    original: &Invitation,
    username: &str,
    hash: &str,
    request_id: &str,
) -> Result<Result<AcceptedInvitation, AcceptError>> {
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut **tx)
        .await?;
    db::set_global_scope(tx).await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut **tx)
        .await?;
    let organization: Option<String> = sqlx::query_scalar(
        "SELECT o.id FROM organizations o JOIN tenants t ON t.id = o.tenant_id
         WHERE o.id = $1 AND o.tenant_id = $2 AND o.kind = 'customer'
           AND o.status = 'active' AND t.status = 'active' FOR NO KEY UPDATE OF o",
    )
    .bind(&original.organization_id)
    .bind(&original.tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    if organization.is_none() {
        return Ok(Err(AcceptError::Unavailable));
    }
    let locked_query = format!("{INVITATION_QUERY} AND i.id = $2 FOR UPDATE OF i");
    let invitation: Option<Invitation> = sqlx::query_as(sqlx::AssertSqlSafe(locked_query))
        .bind(digest)
        .bind(&original.id)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(invitation) = invitation else {
        return Ok(Err(AcceptError::Unavailable));
    };
    if account_exists(tx, username, &invitation.recipient).await? {
        return Ok(Err(AcceptError::AccountExists));
    }
    let user_id = Uuid::new_v4().to_string();
    let member_id = format!("user-{user_id}");
    if !create_identity(
        tx,
        &user_id,
        &member_id,
        username,
        &invitation.recipient,
        hash,
    )
    .await?
    {
        return Ok(Err(AcceptError::AccountExists));
    }
    sqlx::query("INSERT INTO organization_memberships (organization_id, principal_id, status, management_role)
                 VALUES ($1, $2, 'active', 'member')")
        .bind(&invitation.organization_id).bind(&member_id).execute(&mut **tx).await?;
    db::set_tenant_context_for_organization(tx, &member_id, &invitation.organization_id).await?;
    let role = sqlx::query(
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
         SELECT $1, $2, r.id FROM roles r WHERE r.id = $3 AND r.scope = 'organization'
           AND r.system AND r.assignable_to = 'user'
           AND NOT EXISTS (SELECT 1 FROM role_permissions p WHERE p.role_id = r.id)",
    )
    .bind(&invitation.organization_id)
    .bind(&member_id)
    .bind(MEMBER_ROLE)
    .execute(&mut **tx)
    .await?;
    ensure!(
        role.rows_affected() == 1,
        "ordinary member role is unavailable"
    );
    let consumed = sqlx::query(
        "UPDATE console_organization_invitations SET accepted_at = clock_timestamp()
         WHERE id = $1 AND delivery_status = 'sent' AND revoked_at IS NULL AND accepted_at IS NULL
           AND expires_at > clock_timestamp()",
    )
    .bind(&invitation.id)
    .execute(&mut **tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Ok(Err(AcceptError::Unavailable));
    }
    let accepted = AcceptedInvitation {
        organization_id: invitation.organization_id,
        member_id,
        user_id,
    };
    record_acceptance(tx, &invitation.id, &accepted, request_id).await?;
    Ok(Ok(accepted))
}

/// Serialize concurrent acceptances for the same normalized account details.
/// The unique user constraints also protect against exact matches from other flows.
async fn account_exists(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
    email: &str,
) -> Result<bool> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(key) FROM (
             SELECT DISTINCT hashtextextended(lower(value), 0) AS key
             FROM unnest(ARRAY[$1::text, $2::text]) AS value ORDER BY key
         ) locks",
    )
    .bind(username)
    .bind(email)
    .execute(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE lower(btrim(username)) = lower($1)
                         OR lower(btrim(email)) = lower($2))",
    )
    .bind(username)
    .bind(email)
    .fetch_one(&mut **tx)
    .await?)
}

/// Never merge with an existing identity, including a concurrent exact match.
async fn create_identity(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    principal: &str,
    username: &str,
    email: &str,
    hash: &str,
) -> Result<bool> {
    let inserted = sqlx::query(
        "INSERT INTO users (id, username, email, email_verified, user_class, password_hash, active)
         VALUES ($1, $2, $3, TRUE, 'external_customer', $4, TRUE) ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(username)
    .bind(email)
    .bind(hash)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO principals (id, principal_type, subject, ref_id, display_name, active)
         VALUES ($1, 'user', $2, $3, $4, TRUE)",
    )
    .bind(principal)
    .bind(format!("user:{user_id}"))
    .bind(user_id)
    .bind(username)
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// The server creates an independent operation ID. No credential, password,
/// recipient or username is stored in the operation or audit record.
async fn record_acceptance(
    tx: &mut Transaction<'_, Postgres>,
    invitation_id: &str,
    accepted: &AcceptedInvitation,
    request_id: &str,
) -> Result<()> {
    let operation_id = Uuid::new_v4().to_string();
    let fingerprint = browser::token_digest(invitation_id);
    let ctx = OperationContext {
        operation_id: &operation_id,
        organization_id: Some(&accepted.organization_id),
        actor_id: &accepted.user_id,
        permission: PERMISSION,
        fingerprint: &fingerprint,
    };
    ensure!(
        matches!(operations::claim(tx, &ctx).await?, Claim::New),
        "operation ID collision"
    );
    let event = audit::record_invitation(
        tx,
        &ctx,
        &accepted.member_id,
        request_id,
        "invitation.accept",
        "success",
    )
    .await?;
    let response = StoredResponse {
        status: 201,
        body: serde_json::to_value(accepted)?,
        etag: None,
    };
    operations::complete(tx, &ctx, &accepted.member_id, &event, &response).await
}

#[cfg(test)]
#[path = "invitation_accept_tests.rs"]
mod tests;
