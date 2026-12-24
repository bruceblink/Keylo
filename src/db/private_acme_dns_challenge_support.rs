use anyhow::{ensure, Result};
use chrono::NaiveDateTime;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::models::{
    PrivateAcmeAuthorizationOutcome, PrivateAcmeDnsChallenge, PrivateAcmeDnsChallengeOutcome,
    PrivateAcmeOrder, PrivateAcmeOrderName, PrivateAcmeOrderSnapshot,
    PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID, PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING,
    PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING, PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID,
};

use super::private_acme_orders::{self, validate_active_profile_provider, Scope};

pub(super) const CHALLENGE_COLUMNS: &str =
    "id, tenant_id, organization_id, trust_domain_id, account_id, order_id, profile_id, \
     profile_version, issuer_provider_id, grant_id, dns_name, token, status, attempt_count, \
     claim_generation, claim_expires_at, last_error_code, validated_at, expires_at, created_at, updated_at";
const ORDER_NAME_COLUMNS: &str =
    "order_id, tenant_id, organization_id, trust_domain_id, account_id, profile_id, profile_version, \
     issuer_provider_id, grant_id, dns_name, authorization_status, expires_at, created_at";

pub(super) async fn insert_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    order: &PrivateAcmeOrder,
    name: &PrivateAcmeOrderName,
    token: &str,
) -> Result<PrivateAcmeDnsChallenge> {
    let insert = format!(
        "INSERT INTO private_acme_dns_challenges
         (id, tenant_id, organization_id, trust_domain_id, account_id, order_id, profile_id,
          profile_version, issuer_provider_id, grant_id, dns_name, token, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (order_id, dns_name) DO NOTHING RETURNING {CHALLENGE_COLUMNS}"
    );
    let inserted = sqlx::query_as::<_, PrivateAcmeDnsChallenge>(sqlx::AssertSqlSafe(insert))
        .bind(Uuid::new_v4().simple().to_string())
        .bind(&order.tenant_id)
        .bind(&order.organization_id)
        .bind(&order.trust_domain_id)
        .bind(&order.account_id)
        .bind(&order.id)
        .bind(&order.profile_id)
        .bind(order.profile_version)
        .bind(&order.issuer_provider_id)
        .bind(&name.grant_id)
        .bind(&name.dns_name)
        .bind(token)
        .bind(order.expires_at)
        .fetch_optional(&mut **transaction)
        .await?;
    if let Some(challenge) = inserted {
        return Ok(challenge);
    }
    find_challenge(
        transaction,
        &order.trust_domain_id,
        &order.account_id,
        &order.id,
        &name.dns_name,
        true,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_dns_challenge_create_conflict"))
}

pub(super) async fn lock_order(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
) -> Result<PrivateAcmeOrder> {
    let query = format!(
        "SELECT {} FROM private_acme_orders
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3
           AND protocol_request_digest IS NOT NULL FOR UPDATE",
        private_acme_orders::ORDER_COLUMNS
    );
    sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .bind(trust_domain_id)
        .bind(account_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_order_not_found"))
}

pub(super) async fn lock_order_name(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
    dns_name: &str,
) -> Result<PrivateAcmeOrderName> {
    let query = format!(
        "SELECT {ORDER_NAME_COLUMNS} FROM private_acme_order_names
         WHERE order_id = $1 AND dns_name = $2 FOR UPDATE"
    );
    sqlx::query_as::<_, PrivateAcmeOrderName>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .bind(dns_name)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_order_name_not_found"))
}

pub(super) async fn lock_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    challenge_id: &str,
) -> Result<PrivateAcmeDnsChallenge> {
    find_challenge_by_id(transaction, trust_domain_id, account_id, challenge_id, true)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_dns_challenge_not_found"))
}

pub(super) async fn find_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    dns_name: &str,
    for_update: bool,
) -> Result<Option<PrivateAcmeDnsChallenge>> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let query = format!(
        "SELECT {CHALLENGE_COLUMNS} FROM private_acme_dns_challenges
         WHERE trust_domain_id = $1 AND account_id = $2 AND order_id = $3 AND dns_name = $4{lock}"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeDnsChallenge>(sqlx::AssertSqlSafe(query))
            .bind(trust_domain_id)
            .bind(account_id)
            .bind(order_id)
            .bind(dns_name)
            .fetch_optional(&mut **transaction)
            .await?,
    )
}

pub(super) async fn find_challenge_by_id(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
    challenge_id: &str,
    for_update: bool,
) -> Result<Option<PrivateAcmeDnsChallenge>> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let query = format!(
        "SELECT {CHALLENGE_COLUMNS} FROM private_acme_dns_challenges
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3{lock}"
    );
    Ok(
        sqlx::query_as::<_, PrivateAcmeDnsChallenge>(sqlx::AssertSqlSafe(query))
            .bind(challenge_id)
            .bind(trust_domain_id)
            .bind(account_id)
            .fetch_optional(&mut **transaction)
            .await?,
    )
}

pub(super) async fn account_key_thumbprint(
    transaction: &mut Transaction<'_, Postgres>,
    trust_domain_id: &str,
    account_id: &str,
) -> Result<String> {
    sqlx::query_scalar(
        "SELECT key_thumbprint FROM private_acme_accounts
         WHERE id = $1 AND trust_domain_id = $2 AND status = 'valid' FOR SHARE",
    )
    .bind(account_id)
    .bind(trust_domain_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| anyhow::anyhow!("private_acme_account_not_active"))
}

pub(super) async fn validate_order_name_binding(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &Scope,
    order: &PrivateAcmeOrder,
    name: &PrivateAcmeOrderName,
    now: NaiveDateTime,
) -> Result<()> {
    ensure!(
        name.tenant_id == order.tenant_id
            && name.organization_id == order.organization_id
            && name.trust_domain_id == order.trust_domain_id
            && name.account_id == order.account_id
            && name.profile_id == order.profile_id
            && name.profile_version == order.profile_version
            && name.issuer_provider_id == order.issuer_provider_id
            && name.expires_at == order.expires_at,
        "private_acme_dns_challenge_order_name_scope_mismatch"
    );
    let query = format!(
        "SELECT {} FROM private_acme_dns_grants
         WHERE id = $1 AND trust_domain_id = $2 AND account_id = $3
           AND dns_name = $4 AND expires_at > $5 FOR SHARE",
        private_acme_orders::DNS_GRANT_COLUMNS
    );
    let grant = sqlx::query_as::<_, crate::models::PrivateAcmeDnsGrant>(sqlx::AssertSqlSafe(query))
        .bind(&name.grant_id)
        .bind(&order.trust_domain_id)
        .bind(&order.account_id)
        .bind(&name.dns_name)
        .bind(now)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| anyhow::anyhow!("private_acme_dns_grant_not_active"))?;
    ensure!(
        grant.tenant_id == scope.tenant_id
            && grant.organization_id == scope.organization_id
            && grant.profile_id == order.profile_id
            && grant.profile_version == order.profile_version
            && grant.issuer_provider_id == order.issuer_provider_id,
        "private_acme_dns_challenge_grant_scope_mismatch"
    );
    validate_active_profile_provider(
        transaction,
        scope,
        &order.trust_domain_id,
        &order.profile_id,
        order.profile_version,
        &order.issuer_provider_id,
    )
    .await
}

pub(super) async fn validate_challenge_binding(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &Scope,
    order: &PrivateAcmeOrder,
    name: &PrivateAcmeOrderName,
    challenge: &PrivateAcmeDnsChallenge,
    now: NaiveDateTime,
) -> Result<()> {
    ensure!(
        challenge.tenant_id == order.tenant_id
            && challenge.organization_id == order.organization_id
            && challenge.trust_domain_id == order.trust_domain_id
            && challenge.account_id == order.account_id
            && challenge.order_id == order.id
            && challenge.profile_id == order.profile_id
            && challenge.profile_version == order.profile_version
            && challenge.issuer_provider_id == order.issuer_provider_id
            && challenge.grant_id == name.grant_id
            && challenge.dns_name == name.dns_name
            && challenge.expires_at == order.expires_at,
        "private_acme_dns_challenge_binding_mismatch"
    );
    validate_order_name_binding(transaction, scope, order, name, now).await
}

pub(super) fn validate_current_claim(
    challenge: &PrivateAcmeDnsChallenge,
    claim_generation: i64,
    now: NaiveDateTime,
) -> Result<()> {
    ensure!(
        challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING
            && challenge.claim_generation == claim_generation
            && challenge
                .claim_expires_at
                .is_some_and(|expires_at| expires_at > now),
        "private_acme_dns_challenge_claim_stale"
    );
    Ok(())
}

pub(super) fn finish_state(
    outcome: PrivateAcmeDnsChallengeOutcome,
    challenge: &PrivateAcmeDnsChallenge,
    now: NaiveDateTime,
) -> (
    &'static str,
    Option<&'static str>,
    Option<NaiveDateTime>,
    Option<PrivateAcmeAuthorizationOutcome>,
) {
    match outcome {
        PrivateAcmeDnsChallengeOutcome::Valid => (
            PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID,
            None,
            Some(now),
            Some(PrivateAcmeAuthorizationOutcome::Valid),
        ),
        PrivateAcmeDnsChallengeOutcome::Invalid => (
            PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID,
            Some("txt_mismatch"),
            None,
            Some(PrivateAcmeAuthorizationOutcome::Invalid),
        ),
        PrivateAcmeDnsChallengeOutcome::ResolverUnavailable if challenge.attempt_count < 5 => (
            PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING,
            Some("resolver_unavailable"),
            None,
            None,
        ),
        PrivateAcmeDnsChallengeOutcome::ResolverUnavailable => (
            PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID,
            Some("attempts_exhausted"),
            None,
            Some(PrivateAcmeAuthorizationOutcome::Invalid),
        ),
    }
}

pub(super) async fn update_challenge_result(
    transaction: &mut Transaction<'_, Postgres>,
    challenge: &PrivateAcmeDnsChallenge,
    status: &str,
    error_code: Option<&str>,
    validated_at: Option<NaiveDateTime>,
) -> Result<()> {
    sqlx::query(
        "UPDATE private_acme_dns_challenges
         SET status = $2, claim_expires_at = NULL,
             last_error_code = $3, validated_at = $4
         WHERE id = $1 AND status = $5 AND claim_generation = $6",
    )
    .bind(&challenge.id)
    .bind(status)
    .bind(error_code)
    .bind(validated_at)
    .bind(PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING)
    .bind(challenge.claim_generation)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(super) async fn load_order_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    order_id: &str,
) -> Result<PrivateAcmeOrderSnapshot> {
    let query = format!(
        "SELECT {} FROM private_acme_orders WHERE id = $1",
        private_acme_orders::ORDER_COLUMNS
    );
    let order = sqlx::query_as::<_, PrivateAcmeOrder>(sqlx::AssertSqlSafe(query))
        .bind(order_id)
        .fetch_one(&mut **transaction)
        .await?;
    let names = private_acme_orders::load_order_names(transaction, order_id).await?;
    Ok(PrivateAcmeOrderSnapshot { order, names })
}
