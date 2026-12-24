//! Persistent account and replay-nonce state for the private ACME service.
//!
//! Account rows retain only a public P-256 JWK and public account fields. The
//! nonce operations are scoped to one active trust domain and use PostgreSQL
//! row locks so concurrent requests cannot consume one value twice.

use anyhow::{bail, ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse,
    ThumbprintHash,
};
use serde_json::{json, Value};
use sqlx::{types::Json, PgPool, Row, Transaction};
use uuid::Uuid;

use crate::models::{
    PrivateAcmeAccount, PrivateAcmeNonceConsumeResult, RegisterPrivateAcmeAccountParams,
    UpdatePrivateAcmeAccountParams,
};

#[path = "private_acme_certificates.rs"]
mod certificates;
pub use certificates::{get_private_acme_certificate, record_private_acme_certificate};

#[path = "private_acme_certificate_revocations.rs"]
mod certificate_revocations;
pub use certificate_revocations::record_private_acme_certificate_revocation;
#[cfg(unix)]
pub(crate) use certificate_revocations::{
    find_private_acme_certificate_owner, revoke_private_acme_certificate_with_crl_signer,
    PrivateAcmeCertificateRevocationActor, PrivateAcmeCertificateRevocationOutcome,
};

const PRIVATE_ACME_ACCOUNT_COLUMNS: &str =
    "id, tenant_id, organization_id, trust_domain_id, key_thumbprint, public_jwk, contacts, \
     terms_of_service_agreed, status, created_at, updated_at";
const MAX_PRIVATE_ACME_NONCE_TTL_SECONDS: i64 = 300;
const MAX_PRIVATE_ACME_NONCE_CLEANUP_BATCH: i64 = 1000;

/// Register a public account key or return its existing account in this trust domain.
pub async fn register_private_acme_account(
    pool: &PgPool,
    params: RegisterPrivateAcmeAccountParams<'_>,
) -> Result<PrivateAcmeAccount> {
    Ok(register_private_acme_account_with_status(pool, params)
        .await?
        .0)
}

/// Register an account key and report whether this transaction inserted it.
pub async fn register_private_acme_account_with_status(
    pool: &PgPool,
    params: RegisterPrivateAcmeAccountParams<'_>,
) -> Result<(PrivateAcmeAccount, bool)> {
    let trust_domain_id = required_identifier(params.trust_domain_id, "trust_domain_id")?;
    validate_contacts(params.contacts)?;
    let (key_thumbprint, public_jwk) = normalized_public_jwk(params.public_jwk)?;
    let contacts = serde_json::to_value(params.contacts)?;

    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let (tenant_id, organization_id) =
        active_trust_domain_scope(&mut transaction, &trust_domain_id).await?;
    let account_id = Uuid::new_v4().simple().to_string();
    let insert_sql = format!(
        "INSERT INTO private_acme_accounts
            (id, tenant_id, organization_id, trust_domain_id, key_thumbprint,
             public_jwk, contacts, terms_of_service_agreed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (trust_domain_id, key_thumbprint) DO NOTHING
         RETURNING {PRIVATE_ACME_ACCOUNT_COLUMNS}"
    );
    let inserted = sqlx::query_as::<_, PrivateAcmeAccount>(sqlx::AssertSqlSafe(insert_sql))
        .bind(account_id)
        .bind(&tenant_id)
        .bind(&organization_id)
        .bind(&trust_domain_id)
        .bind(&key_thumbprint)
        .bind(Json(public_jwk))
        .bind(Json(contacts))
        .bind(params.terms_of_service_agreed)
        .fetch_optional(&mut *transaction)
        .await?;

    let (account, created) = match inserted {
        Some(account) => (account, true),
        None => {
            let select_sql = format!(
                "SELECT {PRIVATE_ACME_ACCOUNT_COLUMNS}
                 FROM private_acme_accounts
                 WHERE trust_domain_id = $1 AND key_thumbprint = $2"
            );
            (
                sqlx::query_as::<_, PrivateAcmeAccount>(sqlx::AssertSqlSafe(select_sql))
                    .bind(&trust_domain_id)
                    .bind(&key_thumbprint)
                    .fetch_one(&mut *transaction)
                    .await?,
                false,
            )
        }
    };

    transaction.commit().await?;
    Ok((account, created))
}

/// Update account contacts or deactivate one active account in its trust domain.
pub async fn update_private_acme_account(
    pool: &PgPool,
    params: UpdatePrivateAcmeAccountParams<'_>,
) -> Result<Option<PrivateAcmeAccount>> {
    let trust_domain_id = required_identifier(params.trust_domain_id, "trust_domain_id")?;
    let account_id = required_identifier(params.account_id, "account_id")?;
    let contacts = match params.contacts {
        Some(contacts) => {
            validate_contacts(contacts)?;
            Some(Json(serde_json::to_value(contacts)?))
        }
        None => None,
    };
    ensure!(
        contacts.is_some() || params.deactivate,
        "private_acme_account_update_empty"
    );
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let query = format!(
        "UPDATE private_acme_accounts AS account
         SET contacts = COALESCE($3, account.contacts),
             status = CASE WHEN $4 THEN 'deactivated' ELSE account.status END
         WHERE account.trust_domain_id = $1 AND account.id = $2
           AND account.status = 'valid'
           AND EXISTS (
               SELECT 1 FROM trust_domains AS domain
               WHERE domain.id = account.trust_domain_id
                 AND domain.status = 'active'
           )
         RETURNING {PRIVATE_ACME_ACCOUNT_COLUMNS}"
    );
    let account = sqlx::query_as::<_, PrivateAcmeAccount>(sqlx::AssertSqlSafe(query))
        .bind(trust_domain_id)
        .bind(account_id)
        .bind(contacts)
        .bind(params.deactivate)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(account)
}

/// Find one active account by its opaque URL identifier inside one trust domain.
pub async fn get_private_acme_account(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
) -> Result<Option<PrivateAcmeAccount>> {
    let trust_domain_id = required_identifier(trust_domain_id, "trust_domain_id")?;
    let account_id = required_identifier(account_id, "account_id")?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let query = format!(
        "SELECT {PRIVATE_ACME_ACCOUNT_COLUMNS}
         FROM private_acme_accounts
         WHERE trust_domain_id = $1 AND id = $2
           AND status = 'valid'
           AND EXISTS (
               SELECT 1 FROM trust_domains AS domain
               WHERE domain.id = private_acme_accounts.trust_domain_id
                 AND domain.status = 'active'
           )"
    );
    let account = sqlx::query_as::<_, PrivateAcmeAccount>(sqlx::AssertSqlSafe(query))
        .bind(trust_domain_id)
        .bind(account_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(account)
}

/// Find an active account by the RFC 7638 thumbprint of its public key.
pub async fn get_private_acme_account_by_thumbprint(
    pool: &PgPool,
    trust_domain_id: &str,
    key_thumbprint: &str,
) -> Result<Option<PrivateAcmeAccount>> {
    let trust_domain_id = required_identifier(trust_domain_id, "trust_domain_id")?;
    let key_thumbprint = required_thumbprint(key_thumbprint)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let query = format!(
        "SELECT {PRIVATE_ACME_ACCOUNT_COLUMNS}
         FROM private_acme_accounts
         WHERE trust_domain_id = $1 AND key_thumbprint = $2
           AND status = 'valid'
           AND EXISTS (
               SELECT 1 FROM trust_domains AS domain
               WHERE domain.id = private_acme_accounts.trust_domain_id
                 AND domain.status = 'active'
           )"
    );
    let account = sqlx::query_as::<_, PrivateAcmeAccount>(sqlx::AssertSqlSafe(query))
        .bind(trust_domain_id)
        .bind(key_thumbprint)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(account)
}

/// Create one fresh base64url Replay-Nonce for an active trust domain.
pub async fn issue_private_acme_nonce(
    pool: &PgPool,
    trust_domain_id: &str,
    ttl_seconds: i64,
) -> Result<String> {
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let nonce =
        issue_private_acme_nonce_in_transaction(&mut transaction, trust_domain_id, ttl_seconds)
            .await?;
    transaction.commit().await?;
    Ok(nonce)
}

pub(crate) async fn issue_private_acme_nonce_in_transaction(
    transaction: &mut Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
    ttl_seconds: i64,
) -> Result<String> {
    ensure!(
        (1..=MAX_PRIVATE_ACME_NONCE_TTL_SECONDS).contains(&ttl_seconds),
        "private_acme_nonce_ttl_invalid"
    );
    let trust_domain_id = required_identifier(trust_domain_id, "trust_domain_id")?;
    let nonce = new_nonce();
    let (tenant_id, organization_id) =
        active_trust_domain_scope(transaction, &trust_domain_id).await?;
    sqlx::query(
        "INSERT INTO private_acme_nonces
            (nonce, tenant_id, organization_id, trust_domain_id, expires_at)
         VALUES ($1, $2, $3, $4,
                 (clock_timestamp() AT TIME ZONE 'UTC') + ($5 * INTERVAL '1 second'))",
    )
    .bind(&nonce)
    .bind(tenant_id)
    .bind(organization_id)
    .bind(trust_domain_id)
    .bind(ttl_seconds)
    .execute(&mut **transaction)
    .await?;
    Ok(nonce)
}

/// Atomically consume a nonce once, returning distinct used, expired, and unknown states.
pub async fn consume_private_acme_nonce(
    pool: &PgPool,
    trust_domain_id: &str,
    nonce: &str,
) -> Result<PrivateAcmeNonceConsumeResult> {
    let trust_domain_id = required_identifier(trust_domain_id, "trust_domain_id")?;
    let nonce = required_nonce(nonce)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let row = sqlx::query(
        "SELECT nonce_row.consumed_at
         FROM private_acme_nonces AS nonce_row
         INNER JOIN trust_domains AS domain ON domain.id = nonce_row.trust_domain_id
         WHERE nonce_row.nonce = $1
           AND nonce_row.trust_domain_id = $2
           AND domain.status = 'active'
         FOR UPDATE OF nonce_row",
    )
    .bind(&nonce)
    .bind(&trust_domain_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let result = match row {
        None => PrivateAcmeNonceConsumeResult::NotFound,
        Some(row)
            if row
                .get::<Option<chrono::NaiveDateTime>, _>("consumed_at")
                .is_some() =>
        {
            PrivateAcmeNonceConsumeResult::AlreadyUsed
        }
        Some(_) => {
            let consumed = sqlx::query_scalar::<_, String>(
                "WITH nonce_clock AS MATERIALIZED (
                     SELECT clock_timestamp() AT TIME ZONE 'UTC' AS now_utc
                 )
                 UPDATE private_acme_nonces AS nonce_row
                 SET consumed_at = nonce_clock.now_utc
                 FROM nonce_clock
                 WHERE nonce_row.nonce = $1
                   AND nonce_row.trust_domain_id = $2
                   AND nonce_row.consumed_at IS NULL
                   AND nonce_row.expires_at > nonce_clock.now_utc
                 RETURNING nonce_row.nonce",
            )
            .bind(&nonce)
            .bind(&trust_domain_id)
            .fetch_optional(&mut *transaction)
            .await?;
            if consumed.is_some() {
                PrivateAcmeNonceConsumeResult::Consumed
            } else {
                PrivateAcmeNonceConsumeResult::Expired
            }
        }
    };

    transaction.commit().await?;
    Ok(result)
}

/// Remove an ordered, bounded batch of expired nonces.
pub async fn cleanup_expired_private_acme_nonces(pool: &PgPool, limit: i64) -> Result<u64> {
    ensure!(
        (1..=MAX_PRIVATE_ACME_NONCE_CLEANUP_BATCH).contains(&limit),
        "private_acme_nonce_cleanup_limit_invalid"
    );
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let result = sqlx::query(
        "DELETE FROM private_acme_nonces
         WHERE nonce IN (
             SELECT nonce FROM private_acme_nonces
             WHERE expires_at <= clock_timestamp() AT TIME ZONE 'UTC'
             ORDER BY expires_at, nonce
             LIMIT $1
         )",
    )
    .bind(limit)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(result.rows_affected())
}

async fn active_trust_domain_scope(
    transaction: &mut Transaction<'_, sqlx::Postgres>,
    trust_domain_id: &str,
) -> Result<(Option<String>, Option<String>)> {
    let row = sqlx::query(
        "SELECT tenant_id, organization_id
         FROM trust_domains
         WHERE id = $1 AND status = 'active'
         FOR SHARE",
    )
    .bind(trust_domain_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_trust_domain_not_active"))?;
    Ok((
        row.get::<Option<String>, _>("tenant_id"),
        row.get::<Option<String>, _>("organization_id"),
    ))
}

/// Prepare only the validated public P-256 JWK fields needed by ACME account state.
///
/// The HTTP/JWS adapter must verify proof of possession before calling this state
/// boundary. This function does not parse or verify a signed request.
fn normalized_public_jwk(jwk: &Jwk) -> Result<(String, Value)> {
    let parameters = match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(parameters)
            if parameters.curve == EllipticCurve::P256 =>
        {
            parameters
        }
        _ => bail!("private_acme_account_key_unsupported"),
    };
    if jwk
        .common
        .key_algorithm
        .is_some_and(|algorithm| algorithm != KeyAlgorithm::ES256)
        || jwk
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|usage| usage != &PublicKeyUse::Signature)
        || jwk
            .common
            .key_operations
            .as_ref()
            .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
    {
        bail!("private_acme_account_key_usage_invalid");
    }
    validate_coordinate(&parameters.x)?;
    validate_coordinate(&parameters.y)?;

    let thumbprint = jwk.thumbprint(ThumbprintHash::SHA256);
    let public_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": parameters.x,
        "y": parameters.y,
    });
    Ok((thumbprint, public_jwk))
}

fn validate_coordinate(value: &str) -> Result<()> {
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| anyhow::anyhow!("private_acme_account_coordinate_invalid"))?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(decoded) != value {
        bail!("private_acme_account_coordinate_invalid");
    }
    Ok(())
}

fn validate_contacts(contacts: &[String]) -> Result<()> {
    ensure!(
        contacts.len() <= 10,
        "private_acme_account_contacts_invalid"
    );
    if contacts
        .iter()
        .any(|contact| contact.trim().is_empty() || contact.len() > 512)
    {
        bail!("private_acme_account_contacts_invalid");
    }
    Ok(())
}

fn required_identifier(value: &str, field: &'static str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 255 {
        bail!("private_acme_{field}_invalid");
    }
    Ok(value.to_owned())
}

fn required_thumbprint(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() != 43
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("private_acme_account_thumbprint_invalid");
    }
    Ok(value.to_owned())
}

fn required_nonce(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() != 22
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("private_acme_nonce_invalid");
    }
    Ok(value.to_owned())
}

fn new_nonce() -> String {
    URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::new_nonce;

    #[test]
    fn generated_nonces_are_distinct_unpadded_base64url_values() {
        let first = new_nonce();
        let second = new_nonce();
        assert_ne!(first, second);
        assert_eq!(first.len(), 22);
        assert!(first
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
    }
}
