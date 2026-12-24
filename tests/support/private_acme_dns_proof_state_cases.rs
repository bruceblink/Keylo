use anyhow::{bail, ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreatePrivateAcmeProtocolOrderParams, PrivateAcmeDnsChallengeClaimResult,
        PrivateAcmeDnsChallengeOutcome, PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID,
        PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING, PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING,
        PRIVATE_ACME_ORDER_STATUS_INVALID, PRIVATE_ACME_ORDER_STATUS_PENDING,
    },
    private_acme::dns01::Dns01Verifier,
};
use sqlx::PgPool;
use std::time::Duration;

use crate::{
    dns_support::LocalDnsService,
    order_support::{self, DomainSetup},
    proof_test_support::{
        claim_one, claimed, create_order_and_challenges, create_order_and_challenges_until,
        display_dns_error, install_split_proof, verify_claim,
    },
};

pub(crate) async fn crashed_claim_recovery_and_attempt_limit(
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let names = vec![format!("crash-{suffix}.test")];
    let (order, challenges) = create_order_and_challenges(
        runtime_pool,
        setup,
        &names,
        "approval-crash",
        ChronoDuration::minutes(20),
    )
    .await?;
    let first = claim_one(runtime_pool, setup, &challenges[0]).await?;
    tokio::time::sleep(Duration::from_millis(5_200)).await;
    let second = claim_one(runtime_pool, setup, &challenges[0]).await?;
    ensure!(second.claim_generation == first.claim_generation + 1);
    let stale = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &first,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("the old claim must not write a late DNS result");
    ensure!(format!("{stale:#}").contains("private_acme_dns_challenge_claim_stale"));
    let mut current = second;
    for _ in 0..3 {
        let retry = db::finish_private_acme_dns_challenge(
            runtime_pool,
            &current,
            PrivateAcmeDnsChallengeOutcome::ResolverUnavailable,
        )
        .await?;
        ensure!(retry.challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING);
        current = claim_one(runtime_pool, setup, &challenges[0]).await?;
    }
    ensure!(current.challenge.attempt_count == 5);
    tokio::time::sleep(Duration::from_millis(5_200)).await;
    let exhausted = db::claim_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &challenges[0].id,
    )
    .await?;
    let PrivateAcmeDnsChallengeClaimResult::Complete(challenge) = exhausted else {
        bail!("expired fifth claim must become terminal after the retry limit")
    };
    ensure!(challenge.last_error_code.as_deref() == Some("attempts_exhausted"));
    let invalid = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("terminal order disappeared"))?;
    ensure!(invalid.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    ensure!(invalid.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID);
    let late = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &current,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("an expired fifth claim cannot later change the order");
    ensure!(format!("{late:#}").contains("private_acme_dns_challenge_claim_stale"));
    Ok(())
}

pub(crate) async fn expired_proof_does_not_advance_order(
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let names = vec![format!("expires-{suffix}.test")];
    let expiry = Utc::now().naive_utc() + ChronoDuration::seconds(3);
    let (_, challenges) = create_order_and_challenges_until(
        runtime_pool,
        setup,
        &names,
        "approval-short-proof",
        expiry,
    )
    .await?;
    let claim = claim_one(runtime_pool, setup, &challenges[0]).await?;
    let dns = LocalDnsService::start().await?;
    install_split_proof(&dns, &names[0], &claim).await?;
    let verifier = Dns01Verifier::new(dns.address()).map_err(display_dns_error)?;
    ensure!(verify_claim(&verifier, &claim).await?);
    tokio::time::sleep(Duration::from_millis(3_100)).await;
    let result = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &claim,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("an expired order cannot accept a late DNS result");
    ensure!(format!("{result:#}").contains("private_acme_dns_challenge_expired"));
    Ok(())
}

pub(crate) async fn disabled_parent_does_not_accept_late_result(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    verify_deactivated_account_does_not_advance(admin_pool, runtime_pool, suffix).await?;
    verify_disabled_domain_does_not_advance(admin_pool, runtime_pool, suffix).await?;
    verify_retired_profile_does_not_advance(admin_pool, runtime_pool, suffix).await?;
    verify_disabled_issuer_does_not_advance(admin_pool, runtime_pool, suffix).await
}

pub(crate) async fn organization_scope(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let organization_id = order_support::create_organization(admin_pool, suffix).await?;
    let setup = order_support::create_domain_setup(
        admin_pool,
        runtime_pool,
        suffix,
        Some(&organization_id),
        97,
    )
    .await?;
    let dns_name = format!("organization-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-organization-dns-proof",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let order = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &[dns_name],
        },
    )
    .await?;
    ensure!(order.order.tenant_id.is_some());
    ensure!(order.order.organization_id.as_deref() == Some(organization_id.as_str()));
    Ok(())
}

async fn verify_deactivated_account_does_not_advance(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 83).await?;
    let account_id =
        order_support::create_account(runtime_pool, &setup.trust_domain_id, 223).await?;
    let dns_name = format!("deactivated-account-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        &setup,
        &account_id,
        &dns_name,
        "approval-deactivated-account-proof",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let names = vec![dns_name.clone()];
    let order = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            dns_names: &names,
        },
    )
    .await?;
    let challenge = db::create_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &account_id,
        &order.order.id,
        &dns_name,
    )
    .await?;
    let claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &account_id,
            &challenge.id,
        )
        .await?,
    )?;
    db::update_private_acme_account(
        runtime_pool,
        keylo::models::UpdatePrivateAcmeAccountParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            contacts: None,
            deactivate: true,
        },
    )
    .await?;
    let error = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &claim,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("a disabled account cannot apply a late DNS result");
    ensure!(format!("{error:#}").contains("private_acme_account_not_active"));
    assert_admin_order_pending(admin_pool, &order.order.id, &dns_name).await
}

async fn verify_disabled_domain_does_not_advance(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 89).await?;
    let dns_name = format!("disabled-domain-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-disabled-domain-proof",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let names = vec![dns_name.clone()];
    let order = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &names,
        },
    )
    .await?;
    let challenge = db::create_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        &dns_name,
    )
    .await?;
    let claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenge.id,
        )
        .await?,
    )?;
    db::disable_trust_domain(admin_pool, &setup.trust_domain_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("test trust domain should disable"))?;
    let error = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &claim,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("a disabled trust domain cannot apply a late DNS result");
    ensure!(format!("{error:#}").contains("private_acme_trust_domain_not_active"));
    assert_admin_order_pending(admin_pool, &order.order.id, &dns_name).await
}

async fn verify_retired_profile_does_not_advance(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 101).await?;
    let dns_name = format!("retired-profile-{suffix}.test");
    let (order, challenges) = create_order_and_challenges(
        runtime_pool,
        &setup,
        std::slice::from_ref(&dns_name),
        "approval-retired-profile-proof",
        ChronoDuration::minutes(10),
    )
    .await?;
    let claim = claim_one(runtime_pool, &setup, &challenges[0]).await?;
    sqlx::query("UPDATE certificate_profiles SET status = 'retired' WHERE id = $1")
        .bind(&setup.profile_id)
        .execute(admin_pool)
        .await?;
    let error = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &claim,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("a retired profile cannot accept a late DNS result");
    ensure!(format!("{error:#}").contains("private_acme_server_profile_not_active"));
    assert_admin_order_pending(admin_pool, &order.order.id, &dns_name).await
}

async fn verify_disabled_issuer_does_not_advance(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 103).await?;
    let dns_name = format!("disabled-issuer-{suffix}.test");
    let (order, challenges) = create_order_and_challenges(
        runtime_pool,
        &setup,
        std::slice::from_ref(&dns_name),
        "approval-disabled-issuer-proof",
        ChronoDuration::minutes(10),
    )
    .await?;
    let claim = claim_one(runtime_pool, &setup, &challenges[0]).await?;
    sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
        .bind(&setup.issuer_provider_id)
        .execute(admin_pool)
        .await?;
    let error = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &claim,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await
    .expect_err("a disabled issuer cannot accept a late DNS result");
    ensure!(format!("{error:#}").contains("private_acme_issuer_not_available"));
    assert_admin_order_pending(admin_pool, &order.order.id, &dns_name).await
}

async fn assert_admin_order_pending(
    admin_pool: &PgPool,
    order_id: &str,
    dns_name: &str,
) -> Result<()> {
    let (order_status, authorization_status): (String, String) = sqlx::query_as(
        "SELECT order_record.status, order_name.authorization_status
         FROM private_acme_orders AS order_record
         JOIN private_acme_order_names AS order_name ON order_name.order_id = order_record.id
         WHERE order_record.id = $1 AND order_name.dns_name = $2",
    )
    .bind(order_id)
    .bind(dns_name)
    .fetch_one(admin_pool)
    .await?;
    ensure!(order_status == PRIVATE_ACME_ORDER_STATUS_PENDING);
    ensure!(authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING);
    Ok(())
}
