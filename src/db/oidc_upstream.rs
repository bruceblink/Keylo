use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::models::OidcUpstreamAuthorizationState;

#[derive(Debug, Clone)]
pub struct ConsumedOidcUpstreamAuthorization {
    pub source_id: String,
    pub nonce_hash: String,
    pub code_verifier_encrypted: String,
}

async fn set_source_scope(
    transaction: &mut Transaction<'_, Postgres>,
    source_id: &str,
) -> Result<()> {
    let organization_id: Option<String> = sqlx::query_scalar(
        "SELECT organization_id FROM identity_sources
         WHERE id = $1 AND active = TRUE AND source_type = 'oidc_upstream'",
    )
    .bind(source_id)
    .fetch_optional(&mut **transaction)
    .await?
    .flatten();
    match organization_id {
        Some(organization_id) => {
            crate::db::set_public_tenant_context_for_organization(transaction, &organization_id)
                .await?;
        }
        None => crate::db::set_global_scope(transaction).await?,
    }
    Ok(())
}

fn opaque_hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Persist an opaque upstream authorization transaction without storing replayable secrets.
pub async fn create_oidc_upstream_authorization(
    pool: &PgPool,
    source_id: &str,
    authorization: &OidcUpstreamAuthorizationState,
    encrypted_code_verifier: &str,
    expires_at: i64,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    set_source_scope(&mut transaction, source_id).await?;
    sqlx::query(
        "INSERT INTO oidc_upstream_authorizations
         (id, state_hash, source_id, nonce_hash, code_verifier_encrypted, expires_at)
         VALUES ($1, $2, $3, $4, $5, to_timestamp($6))",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(opaque_hash(&authorization.state))
    .bind(source_id)
    .bind(opaque_hash(&authorization.nonce))
    .bind(encrypted_code_verifier)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Atomically consume a callback state so it cannot be replayed after token exchange starts.
pub async fn consume_oidc_upstream_authorization(
    pool: &PgPool,
    state: &str,
) -> Result<Option<ConsumedOidcUpstreamAuthorization>> {
    let mut transaction = pool.begin().await?;
    let source_id: Option<String> = sqlx::query_scalar(
        "SELECT source.id
         FROM oidc_upstream_authorizations AS auth_state
         INNER JOIN identity_sources AS source ON source.id = auth_state.source_id
         WHERE auth_state.state_hash = $1
           AND auth_state.consumed_at IS NULL
           AND auth_state.expires_at > NOW()
         FOR UPDATE OF auth_state",
    )
    .bind(opaque_hash(state))
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(source_id) = source_id else {
        transaction.commit().await?;
        return Ok(None);
    };
    set_source_scope(&mut transaction, &source_id).await?;
    let row = sqlx::query_as::<_, (String, String, String)>(
        "UPDATE oidc_upstream_authorizations SET consumed_at = NOW()
         WHERE state_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
         RETURNING source_id, nonce_hash, code_verifier_encrypted",
    )
    .bind(opaque_hash(state))
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(row.map(|(source_id, nonce_hash, code_verifier_encrypted)| {
        ConsumedOidcUpstreamAuthorization {
            source_id,
            nonce_hash,
            code_verifier_encrypted,
        }
    }))
}

/// Delete unfinished browser transactions when their upstream trust configuration changes.
pub async fn invalidate_oidc_upstream_authorizations(
    pool: &PgPool,
    source_id: &str,
) -> Result<u64> {
    let mut transaction = pool.begin().await?;
    set_source_scope(&mut transaction, source_id).await?;
    let result = sqlx::query(
        "DELETE FROM oidc_upstream_authorizations WHERE source_id = $1 AND consumed_at IS NULL",
    )
    .bind(source_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected())
}

/// Compare a callback value with its retained hash without retaining plaintext state.
pub fn opaque_value_matches(value: &str, expected_hash: &str) -> bool {
    opaque_hash(value) == expected_hash
}

#[cfg(test)]
mod tests {
    use super::{opaque_hash, opaque_value_matches};

    #[test]
    fn opaque_authorization_values_are_verified_without_plaintext_storage() {
        let hash = opaque_hash("one-time-value");
        assert!(opaque_value_matches("one-time-value", &hash));
        assert!(!opaque_value_matches("other-value", &hash));
        assert!(!hash.contains("one-time-value"));
    }
}
