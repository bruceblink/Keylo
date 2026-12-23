use anyhow::{ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{CreatePrivateAcmeProtocolOrderParams, UpdatePrivateAcmeAccountParams},
};
use sqlx::PgPool;

use crate::order_support::{self, DomainSetup};

pub(crate) async fn verify_concurrent_request_reuses_one_order(
    pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("concurrent-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-concurrent-order",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let names = vec![dns_name];
    let request = protocol_order_request(setup, &names);
    let (first, second) = tokio::join!(
        db::create_private_acme_protocol_order(pool, request),
        db::create_private_acme_protocol_order(pool, request)
    );
    let first = first?;
    let second = second?;
    ensure!(first.order.id == second.order.id);
    ensure!(first.names == second.names);
    Ok(())
}

pub(crate) async fn verify_account_domain_and_name_scope(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("scoped-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-account-domain-scope",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let other_account =
        order_support::create_account(runtime_pool, &setup.trust_domain_id, 191).await?;
    let account_error = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &other_account,
            dns_names: std::slice::from_ref(&dns_name),
        },
    )
    .await
    .expect_err("another account cannot use this exact DNS approval");
    ensure!(format!("{account_error:#}").contains("private_acme_dns_grant_not_found"));

    let unapproved_name = format!("unapproved-{suffix}.test");
    let name_error = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &[unapproved_name],
        },
    )
    .await
    .expect_err("an account cannot order a name without an exact active approval");
    ensure!(format!("{name_error:#}").contains("private_acme_dns_grant_not_found"));

    let other_domain =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 53).await?;
    let domain_error = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &other_domain.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &[dns_name],
        },
    )
    .await
    .expect_err("an account cannot cross trust-domain scope");
    ensure!(format!("{domain_error:#}").contains("private_acme_account_scope_mismatch"));
    Ok(())
}

pub(crate) async fn verify_disabled_parent_rejections(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    verify_disabled_account(runtime_pool, setup, suffix).await?;
    verify_disabled_domain(admin_pool, runtime_pool, suffix).await
}

async fn verify_disabled_account(pool: &PgPool, setup: &DomainSetup, suffix: &str) -> Result<()> {
    let account_id = order_support::create_account(pool, &setup.trust_domain_id, 157).await?;
    let dns_name = format!("inactive-account-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &account_id,
        &dns_name,
        "approval-inactive-account",
        Utc::now().naive_utc() + ChronoDuration::minutes(5),
    )
    .await?;
    db::update_private_acme_account(
        pool,
        UpdatePrivateAcmeAccountParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            contacts: None,
            deactivate: true,
        },
    )
    .await?;
    let error = db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            dns_names: &[dns_name],
        },
    )
    .await
    .expect_err("a deactivated ACME account cannot create orders");
    ensure!(format!("{error:#}").contains("private_acme_account_not_active"));
    Ok(())
}

async fn verify_disabled_domain(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 59).await?;
    let dns_name = format!("inactive-domain-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-inactive-domain",
        Utc::now().naive_utc() + ChronoDuration::minutes(5),
    )
    .await?;
    db::disable_trust_domain(admin_pool, &setup.trust_domain_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("test trust domain should disable"))?;
    let error = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &[dns_name],
        },
    )
    .await
    .expect_err("a disabled trust domain cannot create an order");
    ensure!(format!("{error:#}").contains("private_acme_trust_domain_not_active"));
    Ok(())
}

fn protocol_order_request<'a>(
    setup: &'a DomainSetup,
    dns_names: &'a [String],
) -> CreatePrivateAcmeProtocolOrderParams<'a> {
    CreatePrivateAcmeProtocolOrderParams {
        trust_domain_id: &setup.trust_domain_id,
        account_id: &setup.account_id,
        dns_names,
    }
}
