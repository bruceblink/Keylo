//! Internal issuance and atomic consumption of operation-bound step-up proofs.

use super::{browser::token_digest, sessions, verification};
use crate::db;
use anyhow::Result;
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};

/// The write handler supplies its exact request context after authorization.
/// `content_digest` is the SHA-256 of the canonical request body. An empty
/// version denotes an operation without a version. The key is the original
/// idempotency key, never a new key generated during a retry.
#[derive(Serialize)]
pub struct StepUpBinding {
    pub organization_id: String,
    pub operation: String,
    pub target: String,
    pub content_digest: String,
    pub version: String,
    pub idempotency_key: String,
}

impl StepUpBinding {
    pub(super) fn digest(&self) -> Option<String> {
        if self.organization_id.is_empty()
            || self.operation.is_empty()
            || self.target.is_empty()
            || self.idempotency_key.is_empty()
            || self.content_digest.len() != 64
            || !self
                .content_digest
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return None;
        }
        Some(token_digest(
            &serde_json::to_string(self).expect("string fields serialize"),
        ))
    }
}

/// Platform operations have a separate binding domain and need no organization.
#[derive(Serialize)]
pub struct PlatformStepUpBinding {
    pub operation: String,
    pub target: String,
    pub content_digest: String,
    pub version: String,
    pub idempotency_key: String,
}

impl PlatformStepUpBinding {
    pub(super) fn digest(&self) -> Option<String> {
        if self.operation.is_empty()
            || self.target.is_empty()
            || self.idempotency_key.is_empty()
            || self.content_digest.len() != 64
            || !self
                .content_digest
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return None;
        }
        let encoded = serde_json::to_string(&("platform", self)).expect("string fields serialize");
        Some(token_digest(&encoded))
    }
}

/// Create a verification request only for a live, selected organization session.
/// The client can redeem the returned ID but cannot choose the binding.
pub async fn issue(
    pool: &PgPool,
    session_token: &str,
    binding: &StepUpBinding,
) -> Result<Option<String>> {
    let Some(binding_hash) = binding.digest() else {
        return Ok(None);
    };
    issue_bound(
        pool,
        session_token,
        Some(&binding.organization_id),
        &binding_hash,
    )
    .await
}

/// Create a platform request for a live session, including one without an organization.
pub async fn issue_platform(
    pool: &PgPool,
    session_token: &str,
    binding: &PlatformStepUpBinding,
) -> Result<Option<String>> {
    let Some(hash) = binding.digest() else {
        return Ok(None);
    };
    issue_bound(pool, session_token, None, &hash).await
}

async fn issue_bound(
    pool: &PgPool,
    session_token: &str,
    organization: Option<&str>,
    binding_hash: &str,
) -> Result<Option<String>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, session_token, true).await? else {
        return Ok(None);
    };
    if organization.is_some_and(|org| session.organization_id.as_deref() != Some(org)) {
        return Ok(None);
    }
    let Some(account) = sessions::lock_account(&mut tx, &session.user_id).await? else {
        return Ok(None);
    };
    let (totp, _, _) = sessions::factor_policy(&mut tx, &account).await?;
    if !totp {
        return Ok(None);
    }
    sessions::cleanup(&mut tx, &account.id).await?;
    let id = verification::create(
        &mut tx,
        &account,
        token_digest(session_token),
        Some((&session.id, session.tenant_id.as_deref(), binding_hash)),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(id))
}

/// Consume a proof only for the same live session and exact authorized request.
/// A mismatch leaves the original proof available for its intended request.
pub async fn consume(
    pool: &PgPool,
    session_token: &str,
    binding: &StepUpBinding,
    proof: &str,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let consumed = consume_in_transaction(&mut tx, session_token, binding, proof).await?;
    tx.commit().await?;
    Ok(consumed)
}

/// Consume inside the caller's authorized write transaction. The caller sets
/// the verified tenant scope and commits the proof with its business changes.
pub async fn consume_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    session_token: &str,
    binding: &StepUpBinding,
    proof: &str,
) -> Result<bool> {
    let Some(binding_hash) = binding.digest() else {
        return Ok(false);
    };
    consume_bound(
        tx,
        session_token,
        Some(&binding.organization_id),
        &binding_hash,
        proof,
    )
    .await
}

pub(super) async fn consume_platform_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    session_token: &str,
    binding: &PlatformStepUpBinding,
    proof: &str,
) -> Result<bool> {
    let Some(hash) = binding.digest() else {
        return Ok(false);
    };
    consume_bound(tx, session_token, None, &hash, proof).await
}

async fn consume_bound(
    tx: &mut Transaction<'_, Postgres>,
    session_token: &str,
    organization: Option<&str>,
    binding_hash: &str,
    proof: &str,
) -> Result<bool> {
    let Some(session) = sessions::lookup_session(tx, session_token, true).await? else {
        return Ok(false);
    };
    if organization.is_some_and(|org| session.organization_id.as_deref() != Some(org)) {
        return Ok(false);
    }
    let consumed = sqlx::query(
        "DELETE FROM console_step_up_proofs
        WHERE proof_hash = $1 AND session_id = $2 AND user_id = $3 AND tenant_id IS NOT DISTINCT FROM $4
          AND binding_hash = $5 AND expires_at > NOW()",
    )
    .bind(token_digest(proof))
    .bind(session.id)
    .bind(session.user_id)
    .bind(session.tenant_id)
    .bind(binding_hash)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1;
    Ok(consumed)
}

#[cfg(test)]
mod tests {
    use super::StepUpBinding;

    fn binding() -> StepUpBinding {
        StepUpBinding {
            organization_id: "org-1".into(),
            operation: "roles.write".into(),
            target: "member-1".into(),
            content_digest: "a".repeat(64),
            version: "v1".into(),
            idempotency_key: "operation-1".into(),
        }
    }

    #[test]
    fn binding_covers_every_request_field() {
        let original = binding().digest().unwrap();
        for index in 0..5 {
            let mut changed = binding();
            match index {
                0 => changed.operation.push('x'),
                1 => changed.target.push('x'),
                2 => changed.content_digest = "b".repeat(64),
                3 => changed.version.push('x'),
                _ => changed.idempotency_key.push('x'),
            }
            assert_ne!(changed.digest().unwrap(), original);
        }
        let mut invalid = binding();
        invalid.content_digest.clear();
        assert!(invalid.digest().is_none());
        let mut other_org = binding();
        other_org.organization_id.push('x');
        assert_ne!(other_org.digest().unwrap(), original);
    }
}
