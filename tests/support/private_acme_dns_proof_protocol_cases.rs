use crate::{
    dns_support::{LocalDnsService, SilentDnsService},
    order_support::{self, DomainSetup},
    proof_test_support::{
        challenge_owner, claimed, create_order_and_challenges, display_dns_error, expected_value,
        install_split_proof, replay_dns_migration, verify_claim, verify_ready_snapshot,
    },
};
use anyhow::{bail, ensure, Result};
use chrono::Duration as ChronoDuration;
use keylo::{
    db,
    models::{
        PrivateAcmeDnsChallengeClaimResult, PrivateAcmeDnsChallengeOutcome,
        PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID, PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID,
        PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING, PRIVATE_ACME_ORDER_STATUS_INVALID,
        PRIVATE_ACME_ORDER_STATUS_PENDING, PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme::dns01::{Dns01LookupError, Dns01Verifier},
};
use sqlx::PgPool;

pub(crate) async fn valid_multi_name_completion(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let names = vec![format!("one-{suffix}.test"), format!("two-{suffix}.test")];
    let (order, challenges) = create_order_and_challenges(
        runtime_pool,
        setup,
        &names,
        "approval-valid",
        ChronoDuration::minutes(20),
    )
    .await?;
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;
    let (left, right) = tokio::join!(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenges[0].id,
        ),
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenges[0].id,
        )
    );
    let first_claim = match (left?, right?) {
        (
            PrivateAcmeDnsChallengeClaimResult::Claimed(claim),
            PrivateAcmeDnsChallengeClaimResult::InProgress(_),
        )
        | (
            PrivateAcmeDnsChallengeClaimResult::InProgress(_),
            PrivateAcmeDnsChallengeClaimResult::Claimed(claim),
        ) => claim,
        result => bail!("concurrent challenge claims returned {result:?}"),
    };
    let second_claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenges[1].id,
        )
        .await?,
    )?;
    let dns = LocalDnsService::start().await?;
    let verifier = Dns01Verifier::new(dns.address()).map_err(display_dns_error)?;
    install_split_proof(&dns, &names[0], &first_claim).await?;
    install_split_proof(&dns, &names[1], &second_claim).await?;
    let (first_proof, second_proof) = tokio::join!(
        verify_claim(&verifier, &first_claim),
        verify_claim(&verifier, &second_claim)
    );
    ensure!(first_proof? && second_proof?);
    let (first_finish, second_finish) = tokio::join!(
        db::finish_private_acme_dns_challenge(
            runtime_pool,
            &first_claim,
            PrivateAcmeDnsChallengeOutcome::Valid,
        ),
        db::finish_private_acme_dns_challenge(
            runtime_pool,
            &second_claim,
            PrivateAcmeDnsChallengeOutcome::Valid,
        )
    );
    first_finish?;
    second_finish?;
    let ready = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("completed order disappeared"))?;
    verify_ready_snapshot(&ready)?;
    let replay = db::claim_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &challenges[0].id,
    )
    .await?;
    ensure!(matches!(
        replay,
        PrivateAcmeDnsChallengeClaimResult::Complete(_)
    ));
    replay_dns_migration(admin_pool, runtime_pool, setup, &ready, &challenges[0].id).await
}

pub(crate) async fn wrong_txt_and_cname_are_rejected(
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let names = vec![format!("wrong-{suffix}.test")];
    let (order, challenges) = create_order_and_challenges(
        runtime_pool,
        setup,
        &names,
        "approval-wrong",
        ChronoDuration::minutes(10),
    )
    .await?;
    let other_account =
        order_support::create_account(runtime_pool, &setup.trust_domain_id, 211).await?;
    let wrong_account = db::claim_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &other_account,
        &challenges[0].id,
    )
    .await
    .expect_err("another account cannot claim this challenge");
    ensure!(format!("{wrong_account:#}").contains("private_acme_dns_challenge_not_found"));
    let unchanged = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("owned order disappeared after foreign claim"))?;
    ensure!(unchanged.order.status == PRIVATE_ACME_ORDER_STATUS_PENDING);
    let claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenges[0].id,
        )
        .await?,
    )?;
    let dns = LocalDnsService::start().await?;
    let owner = challenge_owner(&names[0]);
    dns.add_txt_segments(&owner, &[b"wrong-dns-value"]).await?;
    let verifier = Dns01Verifier::new(dns.address()).map_err(display_dns_error)?;
    ensure!(!verify_claim(&verifier, &claim).await?);
    let finished = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &claim,
        PrivateAcmeDnsChallengeOutcome::Invalid,
    )
    .await?;
    ensure!(finished.challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID);
    ensure!(finished.order.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    ensure!(
        finished.order.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID
    );
    let repeated = db::claim_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &challenges[0].id,
    )
    .await?;
    ensure!(matches!(
        repeated,
        PrivateAcmeDnsChallengeClaimResult::Complete(_)
    ));

    let cname_names = vec![format!("alias-{suffix}.test")];
    let (cname_order, cname_challenges) = create_order_and_challenges(
        runtime_pool,
        setup,
        &cname_names,
        "approval-cname",
        ChronoDuration::minutes(10),
    )
    .await?;
    let cname_claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &cname_challenges[0].id,
        )
        .await?,
    )?;
    let cname_dns = LocalDnsService::start().await?;
    let target = format!("proof-target-{suffix}.test.");
    cname_dns
        .add_cname(&challenge_owner(&cname_names[0]), &target)
        .await?;
    let expected = expected_value(&cname_claim)?;
    cname_dns
        .add_txt_segments(&target, &[expected.as_bytes()])
        .await?;
    let cname_verifier = Dns01Verifier::new(cname_dns.address()).map_err(display_dns_error)?;
    ensure!(!verify_claim(&cname_verifier, &cname_claim).await?);
    let cname_finish = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &cname_claim,
        PrivateAcmeDnsChallengeOutcome::Invalid,
    )
    .await?;
    ensure!(cname_finish.order.order.id == cname_order.order.id);
    ensure!(cname_finish.order.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    Ok(())
}

pub(crate) async fn resolver_timeout_recovers(
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let names = vec![format!("recover-{suffix}.test")];
    let (order, challenges) = create_order_and_challenges(
        runtime_pool,
        setup,
        &names,
        "approval-recover",
        ChronoDuration::minutes(10),
    )
    .await?;
    let silent = SilentDnsService::start().await?;
    let resolver = silent.address();
    let verifier = Dns01Verifier::new(resolver).map_err(display_dns_error)?;
    let first_claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenges[0].id,
        )
        .await?,
    )?;
    let timed_out = verifier
        .verify(
            &first_claim.challenge.dns_name,
            &first_claim.challenge.token,
            &first_claim.key_thumbprint,
        )
        .await;
    ensure!(matches!(
        timed_out,
        Err(Dns01LookupError::ResolverUnavailable)
    ));
    let failed = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &first_claim,
        PrivateAcmeDnsChallengeOutcome::ResolverUnavailable,
    )
    .await?;
    ensure!(failed.challenge.status == PRIVATE_ACME_DNS_CHALLENGE_STATUS_PENDING);
    ensure!(failed.challenge.attempt_count == 1);
    drop(silent);

    let dns = LocalDnsService::start_at(resolver).await?;
    let second_claim = claimed(
        db::claim_private_acme_dns_challenge(
            runtime_pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &challenges[0].id,
        )
        .await?,
    )?;
    ensure!(second_claim.claim_generation > first_claim.claim_generation);
    install_split_proof(&dns, &names[0], &second_claim).await?;
    ensure!(verify_claim(&verifier, &second_claim).await?);
    let completed = db::finish_private_acme_dns_challenge(
        runtime_pool,
        &second_claim,
        PrivateAcmeDnsChallengeOutcome::Valid,
    )
    .await?;
    ensure!(completed.order.order.id == order.order.id);
    ensure!(completed.order.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
    Ok(())
}
