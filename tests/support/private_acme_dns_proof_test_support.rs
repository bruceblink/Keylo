use crate::{
    dns_support::LocalDnsService,
    order_support::{self, DomainSetup},
};
use anyhow::{bail, ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreatePrivateAcmeProtocolOrderParams, PrivateAcmeDnsChallenge,
        PrivateAcmeDnsChallengeClaim, PrivateAcmeDnsChallengeClaimResult, PrivateAcmeOrderSnapshot,
        PRIVATE_ACME_AUTHORIZATION_STATUS_VALID, PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID,
        PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme::dns01::{expected_txt_value, Dns01LookupError, Dns01Verifier},
};
use sqlx::PgPool;

pub(crate) async fn create_order_and_challenges(
    pool: &PgPool,
    setup: &DomainSetup,
    names: &[String],
    approval_prefix: &str,
    lifetime: ChronoDuration,
) -> Result<(PrivateAcmeOrderSnapshot, Vec<PrivateAcmeDnsChallenge>)> {
    create_order_and_challenges_until(
        pool,
        setup,
        names,
        approval_prefix,
        Utc::now().naive_utc() + lifetime,
    )
    .await
}

pub(crate) async fn create_order_and_challenges_until(
    pool: &PgPool,
    setup: &DomainSetup,
    names: &[String],
    approval_prefix: &str,
    expires_at: chrono::NaiveDateTime,
) -> Result<(PrivateAcmeOrderSnapshot, Vec<PrivateAcmeDnsChallenge>)> {
    for (index, name) in names.iter().enumerate() {
        order_support::create_grant(
            pool,
            setup,
            &setup.account_id,
            name,
            &format!("{approval_prefix}-{index}"),
            expires_at,
        )
        .await?;
    }
    let order = db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: names,
        },
    )
    .await?;
    let mut challenges = Vec::with_capacity(names.len());
    for name in names {
        challenges.push(
            db::create_private_acme_dns_challenge(
                pool,
                &setup.trust_domain_id,
                &setup.account_id,
                &order.order.id,
                name,
            )
            .await?,
        );
    }
    Ok((order, challenges))
}

pub(crate) async fn claim_one(
    pool: &PgPool,
    setup: &DomainSetup,
    challenge: &PrivateAcmeDnsChallenge,
) -> Result<PrivateAcmeDnsChallengeClaim> {
    match db::claim_private_acme_dns_challenge(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &challenge.id,
    )
    .await?
    {
        PrivateAcmeDnsChallengeClaimResult::Claimed(claim) => Ok(claim),
        other => bail!("expected DNS claim, got {other:?}"),
    }
}

pub(crate) async fn install_split_proof(
    dns: &LocalDnsService,
    dns_name: &str,
    claim: &PrivateAcmeDnsChallengeClaim,
) -> Result<()> {
    let expected = expected_value(claim)?;
    let split = expected.len() / 2;
    dns.add_txt_segments(
        &challenge_owner(dns_name),
        &[&expected.as_bytes()[..split], &expected.as_bytes()[split..]],
    )
    .await
}

pub(crate) async fn verify_claim(
    verifier: &Dns01Verifier,
    claim: &PrivateAcmeDnsChallengeClaim,
) -> Result<bool> {
    verifier
        .verify(
            &claim.challenge.dns_name,
            &claim.challenge.token,
            &claim.key_thumbprint,
        )
        .await
        .map_err(display_dns_error)
}

pub(crate) fn expected_value(claim: &PrivateAcmeDnsChallengeClaim) -> Result<String> {
    expected_txt_value(&claim.challenge.token, &claim.key_thumbprint).map_err(display_dns_error)
}

pub(crate) fn challenge_owner(dns_name: &str) -> String {
    format!("_acme-challenge.{dns_name}.")
}

pub(crate) fn claimed(
    result: PrivateAcmeDnsChallengeClaimResult,
) -> Result<PrivateAcmeDnsChallengeClaim> {
    match result {
        PrivateAcmeDnsChallengeClaimResult::Claimed(claim) => Ok(claim),
        other => bail!("expected DNS claim, got {other:?}"),
    }
}

pub(crate) fn display_dns_error(error: Dns01LookupError) -> anyhow::Error {
    anyhow::anyhow!("DNS-01 lookup failed: {error:?}")
}

pub(crate) fn verify_ready_snapshot(snapshot: &PrivateAcmeOrderSnapshot) -> Result<()> {
    ensure!(snapshot.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
    ensure!(snapshot
        .names
        .iter()
        .all(|name| { name.authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_VALID }));
    Ok(())
}

pub(crate) async fn replay_dns_migration(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    snapshot: &PrivateAcmeOrderSnapshot,
    challenge_id: &str,
) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(include_str!(
        "../../migrations/20261225230000_add_private_acme_dns_challenge_state.sql"
    )))
    .execute(admin_pool)
    .await?;
    let challenge = db::get_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        challenge_id,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("valid challenge disappeared after migration replay"))?;
    ensure!(challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID);
    let ready = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &snapshot.order.id,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("ready order disappeared after migration replay"))?;
    verify_ready_snapshot(&ready)
}
