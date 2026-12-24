//! Multi-identifier account authorization checks for T6.2-C2b.

use super::{
    order_support, real_issuance, revoke_cert_acceptance, IssuedCertificateRevocationContext,
};
#[path = "private_acme_other_account_scope_acceptance.rs"]
mod scope_acceptance;
use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use instant_acme::{Account, ChallengeType, Identifier, NewOrder, Order, OrderStatus};
use jsonwebtoken::EncodingKey;
use keylo::{db, models::PrivateAcmeAuthorizationOutcome};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

pub(super) async fn run(
    context: &IssuedCertificateRevocationContext<'_>,
    first_certificate: &real_issuance::IssuedCertificateEvidence,
    renewed_certificate: &real_issuance::IssuedCertificateEvidence,
) -> Result<real_issuance::IssuedCertificateEvidence> {
    revoke_cert_acceptance::verify_revocation_counts(
        context.admin_pool,
        &first_certificate.order_id,
        1,
        1,
    )
    .await?;
    revoke_cert_acceptance::verify_revocation_counts(
        context.admin_pool,
        &renewed_certificate.order_id,
        1,
        1,
    )
    .await?;
    let names = target_names();
    let target_certificate = issue_multi_name_certificate(context, &names).await?;
    let (full_account, full_key) =
        super::create_account(context.directory_url, context.test_root).await?;
    let mut full_order = create_authorization_order(
        context.runtime_pool,
        context.setup,
        &full_account,
        &names,
        Duration::from_secs(600),
    )
    .await?;
    fulfill_all_authorizations(&mut full_order, context.dns, &names).await?;
    let all_valid = names
        .iter()
        .map(|name| (name.as_str(), "valid"))
        .collect::<Vec<_>>();
    verify_authorization_statuses(
        context.admin_pool,
        context.setup,
        &full_account,
        &full_order,
        &all_valid,
    )
    .await?;
    let snapshot = db::list_certificate_revocation_list_snapshot(
        context.admin_pool,
        &context.setup.trust_domain_id,
    )
    .await?;
    let snapshot_serials = snapshot
        .entries
        .iter()
        .map(|entry| {
            let source = if entry
                .certificate_id
                .starts_with("private-acme-certificate:")
            {
                "acme"
            } else {
                "pki"
            };
            (source, entry.serial_number.as_str())
        })
        .collect::<Vec<_>>();
    println!(
        "T6.2-C2b pre-revoke snapshot serials={snapshot_serials:?}, target_serial={}",
        target_certificate.serial_number
    );
    ensure!(
        !snapshot
            .entries
            .iter()
            .any(|entry| entry.serial_number == target_certificate.serial_number),
        "C2b target certificate serial already exists in CRL snapshot"
    );
    verify_non_authorizing_accounts(context, &target_certificate, &names).await?;
    revoke_with_full_authorization(
        context,
        first_certificate,
        &target_certificate,
        &full_account,
        &full_key,
    )
    .await?;
    println!(
        "T6.2-C2b accepted a second account with real DNS-01 authorization for every identifier and rejected incomplete authorization state."
    );
    Ok(target_certificate)
}

async fn issue_multi_name_certificate(
    context: &IssuedCertificateRevocationContext<'_>,
    names: &[String],
) -> Result<real_issuance::IssuedCertificateEvidence> {
    let owner_id = account_id(context.account)?;
    create_dns_grants(
        context.runtime_pool,
        context.setup,
        owner_id,
        names,
        Duration::from_secs(600),
    )
    .await?;
    let identifiers = identifiers(names);
    let mut order = context
        .account
        .new_order(&NewOrder::new(&identifiers))
        .await?;
    fulfill_all_authorizations(&mut order, context.dns, names).await?;
    real_issuance::run_for_names(
        real_issuance::RealIssuanceContext {
            admin_pool: context.admin_pool,
            runtime_pool: context.runtime_pool,
            setup: context.setup,
            client: context.client,
            new_nonce_url: context.new_nonce_url,
            account: context.account,
            encoding_key: context.encoding_key,
            order: &mut order,
            dns_name: &names[0],
            test_root: context.test_root,
            signing_ca: context.signing_ca,
        },
        names,
    )
    .await
}

async fn revoke_with_full_authorization(
    context: &IssuedCertificateRevocationContext<'_>,
    first_certificate: &real_issuance::IssuedCertificateEvidence,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
    requester: &Account,
    requester_key: &EncodingKey,
) -> Result<()> {
    revoke_cert_acceptance::revoke_with_other_account(
        &revoke_context(context, first_certificate),
        requester,
        requester_key,
        target_certificate,
    )
    .await
}

async fn verify_non_authorizing_accounts(
    context: &IssuedCertificateRevocationContext<'_>,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
    names: &[String],
) -> Result<()> {
    verify_partial_pending_account(context, target_certificate, names).await?;
    verify_partial_invalid_account(context, target_certificate, names).await?;
    verify_expired_account(context, target_certificate, names).await?;
    verify_account_without_authorization(context, target_certificate).await?;
    scope_acceptance::verify_wrong_trust_domain_account(context, target_certificate, names).await
}

async fn verify_partial_pending_account(
    context: &IssuedCertificateRevocationContext<'_>,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
    names: &[String],
) -> Result<()> {
    let (account, key) = super::create_account(context.directory_url, context.test_root).await?;
    let order = create_authorization_order(
        context.runtime_pool,
        context.setup,
        &account,
        names,
        Duration::from_secs(600),
    )
    .await?;
    set_authorization_status(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &names[0],
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    verify_authorization_statuses(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &[(names[0].as_str(), "valid"), (names[1].as_str(), "pending")],
    )
    .await?;
    revoke_cert_acceptance::reject_other_account(
        &revoke_context(context, target_certificate),
        &account,
        &key,
        target_certificate,
    )
    .await
}

async fn verify_partial_invalid_account(
    context: &IssuedCertificateRevocationContext<'_>,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
    names: &[String],
) -> Result<()> {
    let (account, key) = super::create_account(context.directory_url, context.test_root).await?;
    let order = create_authorization_order(
        context.runtime_pool,
        context.setup,
        &account,
        names,
        Duration::from_secs(600),
    )
    .await?;
    set_authorization_status(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &names[0],
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    set_authorization_status(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &names[1],
        PrivateAcmeAuthorizationOutcome::Invalid,
    )
    .await?;
    verify_authorization_statuses(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &[(names[0].as_str(), "valid"), (names[1].as_str(), "invalid")],
    )
    .await?;
    revoke_cert_acceptance::reject_other_account(
        &revoke_context(context, target_certificate),
        &account,
        &key,
        target_certificate,
    )
    .await
}

async fn verify_expired_account(
    context: &IssuedCertificateRevocationContext<'_>,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
    names: &[String],
) -> Result<()> {
    let (account, key) = super::create_account(context.directory_url, context.test_root).await?;
    let order = create_authorization_order(
        context.runtime_pool,
        context.setup,
        &account,
        names,
        Duration::from_secs(3),
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(4)).await;
    set_authorization_status(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &names[0],
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    verify_authorization_statuses(
        context.admin_pool,
        context.setup,
        &account,
        &order,
        &[
            (names[0].as_str(), "expired"),
            (names[1].as_str(), "expired"),
        ],
    )
    .await?;
    revoke_cert_acceptance::reject_other_account(
        &revoke_context(context, target_certificate),
        &account,
        &key,
        target_certificate,
    )
    .await
}

async fn verify_account_without_authorization(
    context: &IssuedCertificateRevocationContext<'_>,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
) -> Result<()> {
    let (account, key) = super::create_account(context.directory_url, context.test_root).await?;
    revoke_cert_acceptance::reject_other_account(
        &revoke_context(context, target_certificate),
        &account,
        &key,
        target_certificate,
    )
    .await
}

async fn create_authorization_order(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    names: &[String],
    grant_lifetime: Duration,
) -> Result<Order> {
    create_dns_grants(
        runtime_pool,
        setup,
        account_id(account)?,
        names,
        grant_lifetime,
    )
    .await?;
    let identifiers = identifiers(names);
    account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(anyhow::Error::new)
}

async fn create_dns_grants(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    account_id: &str,
    names: &[String],
    grant_lifetime: Duration,
) -> Result<()> {
    let expires_at = Utc::now().naive_utc() + ChronoDuration::from_std(grant_lifetime)?;
    for name in names {
        order_support::create_grant(
            runtime_pool,
            setup,
            account_id,
            name,
            &format!("c2b-{}-{}", Uuid::new_v4().simple(), name),
            expires_at,
        )
        .await?;
    }
    Ok(())
}

async fn fulfill_all_authorizations(
    order: &mut Order,
    dns: &super::LocalDnsService,
    names: &[String],
) -> Result<()> {
    {
        let mut authorizations = order.authorizations();
        for name in names {
            let mut authorization = authorizations
                .next()
                .await
                .context("newOrder omitted a DNS authorization")??;
            ensure!(authorization.status == instant_acme::AuthorizationStatus::Pending);
            ensure!(authorization.identifier().to_string() == *name);
            let mut challenge = authorization
                .challenge(ChallengeType::Dns01)
                .context("authorization omitted DNS-01")?;
            let proof = challenge.key_authorization().dns_value();
            dns.add_txt_segments(&format!("_acme-challenge.{name}."), &[proof.as_bytes()])
                .await?;
            challenge.set_ready().await?;
        }
        ensure!(authorizations.next().await.is_none());
    }
    ensure!(order.refresh().await?.status == OrderStatus::Ready);
    let mut authorizations = order.authorizations();
    for name in names {
        let authorization = authorizations
            .next()
            .await
            .context("authorized order omitted a DNS authorization")??;
        ensure!(authorization.status == instant_acme::AuthorizationStatus::Valid);
        ensure!(authorization.identifier().to_string() == *name);
    }
    ensure!(authorizations.next().await.is_none());
    Ok(())
}

async fn set_authorization_status(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    order: &Order,
    dns_name: &str,
    outcome: PrivateAcmeAuthorizationOutcome,
) -> Result<()> {
    db::record_private_acme_authorization_outcome(
        pool,
        &setup.trust_domain_id,
        account_id(account)?,
        order_id(order)?,
        dns_name,
        outcome,
    )
    .await?;
    Ok(())
}

async fn verify_authorization_statuses(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    order: &Order,
    expected_statuses: &[(&str, &str)],
) -> Result<()> {
    let status_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT dns_name, authorization_status FROM private_acme_order_names
         WHERE order_id = $1 AND account_id = $2 AND trust_domain_id = $3
         ORDER BY authorization_status, dns_name",
    )
    .bind(order_id(order)?)
    .bind(account_id(account)?)
    .bind(&setup.trust_domain_id)
    .fetch_all(pool)
    .await?;
    ensure!(status_rows.len() == expected_statuses.len());
    for (dns_name, status) in status_rows {
        let expected = expected_statuses
            .iter()
            .find(|(expected_name, _)| *expected_name == dns_name)
            .map(|(_, expected_status)| *expected_status)
            .context("ACME authorization status contains an unexpected name")?;
        ensure!(status == expected, "unexpected ACME authorization state");
    }
    Ok(())
}

fn revoke_context<'a>(
    context: &'a IssuedCertificateRevocationContext<'a>,
    first_certificate: &'a real_issuance::IssuedCertificateEvidence,
) -> revoke_cert_acceptance::RevokeAcceptanceContext<'a> {
    revoke_cert_acceptance::RevokeAcceptanceContext {
        admin_pool: context.admin_pool,
        client: context.client,
        directory_url: context.directory_url,
        new_nonce_url: context.new_nonce_url,
        revoke_cert_url: context.revoke_cert_url,
        trust_domain_id: &context.setup.trust_domain_id,
        account: context.account,
        encoding_key: context.encoding_key,
        test_root: context.test_root,
        signing_ca: context.signing_ca,
        first_certificate,
    }
}

fn target_names() -> Vec<String> {
    let suffix = Uuid::new_v4().simple().to_string();
    vec![
        format!("c2b-left-{suffix}.test"),
        format!("c2b-right-{suffix}.test"),
    ]
}

fn identifiers(names: &[String]) -> Vec<Identifier> {
    names.iter().cloned().map(Identifier::Dns).collect()
}

fn account_id(account: &Account) -> Result<&str> {
    account
        .id()
        .rsplit('/')
        .next()
        .context("ACME account URL has no ID")
}

fn order_id(order: &Order) -> Result<&str> {
    order
        .url()
        .rsplit('/')
        .next()
        .context("ACME order URL has no ID")
}
