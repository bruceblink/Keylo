//! Persistent DNS-01 challenge tokens and exclusive, expiring validation claims.

use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::{PgPool, Postgres, Transaction};

use crate::models::{
    PrivateAcmeAuthorizationOutcome, PrivateAcmeDnsChallenge, PrivateAcmeDnsChallengeClaim,
    PrivateAcmeDnsChallengeClaimResult, PrivateAcmeDnsChallengeFinish,
    PrivateAcmeDnsChallengeOutcome, PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
    PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID, PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING,
    PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING, PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID,
    PRIVATE_ACME_ORDER_STATUS_PENDING,
};

use super::private_acme_dns_challenge_support as support;
use super::private_acme_order_validation::{canonical_dns_name, required_text};
use super::private_acme_orders::{self, active_domain_account_scope};

const MAX_DNS01_ATTEMPTS: i16 = 5;
const CLAIM_LEASE_SECONDS: f64 = 5.0;
use support::CHALLENGE_COLUMNS;

/// Create one stable DNS-01 challenge for a pending order name.
pub async fn create_private_acme_dns_challenge(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    dns_name: &str,
) -> Result<PrivateAcmeDnsChallenge> {
    let trust_domain_id = required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(account_id, "account_id", 255)?;
    let order_id = required_text(order_id, "order_id", 255)?;
    let dns_name = canonical_dns_name(dns_name)?;
    let token = crate::private_acme::dns01::generate_token()
        .map_err(|_| anyhow::anyhow!("private_acme_dns_token_generation_failed"))?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let scope =
        active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let order =
        support::lock_order(&mut transaction, &trust_domain_id, &account_id, &order_id).await?;
    if let Some(challenge) = support::find_challenge(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &order_id,
        &dns_name,
        false,
    )
    .await?
    {
        transaction.commit().await?;
        return Ok(challenge);
    }
    let now = private_acme_orders::database_clock(&mut transaction).await?;
    ensure!(
        order.status == PRIVATE_ACME_ORDER_STATUS_PENDING,
        "private_acme_order_not_pending"
    );
    ensure!(order.expires_at > now, "private_acme_order_expired");
    let name = support::lock_order_name(&mut transaction, &order.id, &dns_name).await?;
    ensure!(
        name.authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
        "private_acme_order_name_not_pending"
    );
    support::validate_order_name_binding(&mut transaction, &scope, &order, &name, now).await?;
    let challenge = support::insert_challenge(&mut transaction, &order, &name, &token).await?;
    transaction.commit().await?;
    Ok(challenge)
}

/// Read a challenge only through its owning active account and trust domain.
pub async fn get_private_acme_dns_challenge(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    challenge_id: &str,
) -> Result<Option<PrivateAcmeDnsChallenge>> {
    let trust_domain_id = required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(account_id, "account_id", 255)?;
    let challenge_id = required_text(challenge_id, "dns_challenge_id", 255)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let query = format!(
        "SELECT {CHALLENGE_COLUMNS} FROM private_acme_dns_challenges
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3"
    );
    let challenge = sqlx::query_as::<_, PrivateAcmeDnsChallenge>(sqlx::AssertSqlSafe(query))
        .bind(challenge_id)
        .bind(trust_domain_id)
        .bind(account_id)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(challenge)
}

/// Read the challenge attached to one exact order name and active account scope.
pub async fn get_private_acme_dns_challenge_for_order_name(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    dns_name: &str,
) -> Result<Option<PrivateAcmeDnsChallenge>> {
    let trust_domain_id = required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(account_id, "account_id", 255)?;
    let order_id = required_text(order_id, "order_id", 255)?;
    let dns_name = canonical_dns_name(dns_name)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let query = format!(
        "SELECT {CHALLENGE_COLUMNS} FROM private_acme_dns_challenges
         WHERE order_id = $1 AND trust_domain_id = $2 AND account_id = $3 AND dns_name = $4"
    );
    let challenge = sqlx::query_as::<_, PrivateAcmeDnsChallenge>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .bind(trust_domain_id)
        .bind(account_id)
        .bind(dns_name)
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(challenge)
}

/// Acquire one DNS query attempt or return the existing busy/terminal state.
pub async fn claim_private_acme_dns_challenge(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    challenge_id: &str,
) -> Result<PrivateAcmeDnsChallengeClaimResult> {
    let trust_domain_id = required_text(trust_domain_id, "trust_domain_id", 255)?;
    let account_id = required_text(account_id, "account_id", 255)?;
    let challenge_id = required_text(challenge_id, "dns_challenge_id", 255)?;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let scope =
        active_domain_account_scope(&mut transaction, &trust_domain_id, &account_id).await?;
    let now = private_acme_orders::database_clock(&mut transaction).await?;
    super::private_acme_protocol_order_state::expire_due_orders(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        now,
    )
    .await?;
    let observed = support::find_challenge_by_id(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &challenge_id,
        false,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_dns_challenge_not_found"))?;
    let order = support::lock_order(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &observed.order_id,
    )
    .await?;
    let challenge = support::lock_challenge(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &challenge_id,
    )
    .await?;
    ensure!(
        challenge.order_id == order.id,
        "private_acme_dns_challenge_order_mismatch"
    );
    if challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID
        || challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID
    {
        transaction.commit().await?;
        return Ok(PrivateAcmeDnsChallengeClaimResult::Complete(challenge));
    }
    if order.expires_at <= now || challenge.expires_at <= now {
        let expired = expire_challenge(&mut transaction, &challenge).await?;
        transaction.commit().await?;
        return Ok(PrivateAcmeDnsChallengeClaimResult::Complete(expired));
    }
    ensure!(
        order.status == PRIVATE_ACME_ORDER_STATUS_PENDING,
        "private_acme_order_not_pending"
    );
    let name = support::lock_order_name(&mut transaction, &order.id, &challenge.dns_name).await?;
    ensure!(
        name.authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
        "private_acme_order_name_not_pending"
    );
    support::validate_challenge_binding(&mut transaction, &scope, &order, &name, &challenge, now)
        .await?;
    if challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING
        && challenge
            .claim_expires_at
            .is_some_and(|expiry| expiry > now)
    {
        transaction.commit().await?;
        return Ok(PrivateAcmeDnsChallengeClaimResult::InProgress(challenge));
    }
    if challenge.attempt_count >= MAX_DNS01_ATTEMPTS {
        let exhausted = invalidate_challenge(
            &mut transaction,
            &challenge,
            "attempts_exhausted",
            PrivateAcmeAuthorizationOutcome::Invalid,
        )
        .await?;
        transaction.commit().await?;
        return Ok(PrivateAcmeDnsChallengeClaimResult::Complete(exhausted));
    }

    claim_challenge(&mut transaction, &challenge, now).await?;
    let claimed = support::lock_challenge(
        &mut transaction,
        &trust_domain_id,
        &account_id,
        &challenge_id,
    )
    .await?;
    let key_thumbprint =
        support::account_key_thumbprint(&mut transaction, &trust_domain_id, &account_id).await?;
    transaction.commit().await?;
    Ok(PrivateAcmeDnsChallengeClaimResult::Claimed(
        PrivateAcmeDnsChallengeClaim {
            claim_generation: claimed.claim_generation,
            challenge: claimed,
            key_thumbprint,
        },
    ))
}

/// Store the DNS result only for the current unexpired claim generation.
pub async fn finish_private_acme_dns_challenge(
    pool: &PgPool,
    claim: &PrivateAcmeDnsChallengeClaim,
    outcome: PrivateAcmeDnsChallengeOutcome,
) -> Result<PrivateAcmeDnsChallengeFinish> {
    let challenge = &claim.challenge;
    let mut transaction = super::private_ca::global_transaction(pool).await?;
    let scope = active_domain_account_scope(
        &mut transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
    )
    .await?;
    let order = support::lock_order(
        &mut transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
        &challenge.order_id,
    )
    .await?;
    let current = support::lock_challenge(
        &mut transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
        &challenge.id,
    )
    .await?;
    let now = private_acme_orders::database_clock(&mut transaction).await?;
    support::validate_current_claim(&current, claim.claim_generation, now)?;
    ensure!(
        order.status == PRIVATE_ACME_ORDER_STATUS_PENDING
            && order.expires_at > now
            && current.expires_at > now,
        "private_acme_dns_challenge_expired"
    );
    let name = support::lock_order_name(&mut transaction, &order.id, &current.dns_name).await?;
    ensure!(
        name.authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
        "private_acme_order_name_not_pending"
    );
    support::validate_challenge_binding(&mut transaction, &scope, &order, &name, &current, now)
        .await?;
    let (status, error_code, validated_at, authorization_outcome) =
        support::finish_state(outcome, &current, now);
    support::update_challenge_result(&mut transaction, &current, status, error_code, validated_at)
        .await?;
    if let Some(authorization_outcome) = authorization_outcome {
        super::private_acme_protocol_order_state::record_private_acme_authorization_outcome_in_transaction(
            &mut transaction,
            &challenge.trust_domain_id,
            &challenge.account_id,
            &challenge.order_id,
            &challenge.dns_name,
            authorization_outcome,
        )
        .await?;
    }
    let updated = support::lock_challenge(
        &mut transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
        &challenge.id,
    )
    .await?;
    let order_snapshot = support::load_order_snapshot(&mut transaction, &order.id).await?;
    transaction.commit().await?;
    Ok(PrivateAcmeDnsChallengeFinish {
        challenge: updated,
        order: order_snapshot,
    })
}

async fn claim_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    challenge: &PrivateAcmeDnsChallenge,
    now: NaiveDateTime,
) -> Result<()> {
    sqlx::query(
        "UPDATE private_acme_dns_challenges
         SET status = $2, attempt_count = attempt_count + 1,
             claim_generation = claim_generation + 1,
             claim_expires_at = (clock_timestamp() AT TIME ZONE 'UTC')
                 + make_interval(secs => $3::double precision),
             last_error_code = NULL
         WHERE id = $1 AND attempt_count < $6 AND expires_at > $7
           AND (status = $4 OR (status = $5 AND claim_expires_at <= $7))",
    )
    .bind(&challenge.id)
    .bind(PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING)
    .bind(CLAIM_LEASE_SECONDS)
    .bind(PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING)
    .bind(PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING)
    .bind(MAX_DNS01_ATTEMPTS)
    .bind(now)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn invalidate_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    challenge: &PrivateAcmeDnsChallenge,
    error_code: &str,
    outcome: PrivateAcmeAuthorizationOutcome,
) -> Result<PrivateAcmeDnsChallenge> {
    sqlx::query(
        "UPDATE private_acme_dns_challenges
         SET status = $2, claim_expires_at = NULL, last_error_code = $3
         WHERE id = $1",
    )
    .bind(&challenge.id)
    .bind(PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID)
    .bind(error_code)
    .execute(&mut **transaction)
    .await?;
    super::private_acme_protocol_order_state::record_private_acme_authorization_outcome_in_transaction(
        transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
        &challenge.order_id,
        &challenge.dns_name,
        outcome,
    )
    .await?;
    support::lock_challenge(
        transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
        &challenge.id,
    )
    .await
}

async fn expire_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    challenge: &PrivateAcmeDnsChallenge,
) -> Result<PrivateAcmeDnsChallenge> {
    if challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING
        || challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING
    {
        sqlx::query(
            "UPDATE private_acme_dns_challenges
             SET status = $2, claim_expires_at = NULL, last_error_code = 'expired'
             WHERE id = $1",
        )
        .bind(&challenge.id)
        .bind(PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID)
        .execute(&mut **transaction)
        .await?;
    }
    support::lock_challenge(
        transaction,
        &challenge.trust_domain_id,
        &challenge.account_id,
        &challenge.id,
    )
    .await
}
