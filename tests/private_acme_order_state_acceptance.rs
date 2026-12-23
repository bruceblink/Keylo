//! PostgreSQL 17 acceptance for exact DNS grants and immutable ACME orders.

#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreatePrivateAcmeDnsGrantParams, CreatePrivateAcmeOrderParams, PrivateAcmeRequestedName,
        UpdatePrivateAcmeAccountParams, PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING,
        PRIVATE_ACME_ORDER_STATUS_PENDING,
    },
};
use order_support::DomainSetup;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::{str::FromStr, time::Duration};
use uuid::Uuid;

const ORDER_STATE_MIGRATION: &str =
    include_str!("../migrations/20261225210000_add_private_acme_order_state.sql");

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_order_state_acceptance.sh"]
async fn private_acme_order_state_binds_exact_grants_and_scope() -> Result<()> {
    let prefix = "keylo_private_acme_order";
    let (maintenance_url, database_name, database_url, admin_pool) =
        test_database::fresh_database(prefix).await?;
    let result = run_with_runtime_role(&admin_pool, &database_url).await;
    admin_pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_with_runtime_role(admin_pool: &PgPool, database_url: &str) -> Result<()> {
    db::run_migrations(admin_pool).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(ORDER_STATE_MIGRATION))
        .execute(admin_pool)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(ORDER_STATE_MIGRATION))
        .execute(admin_pool)
        .await?;

    let role = format!("keylo_acme_order_runtime_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let result = run_order_acceptance(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        result
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_order_acceptance(admin_pool: &PgPool, runtime_pool: &PgPool) -> Result<()> {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_id = order_support::create_organization(admin_pool, &suffix).await?;
    let platform =
        order_support::create_domain_setup(admin_pool, runtime_pool, &suffix, None, 23).await?;
    let organization = order_support::create_domain_setup(
        admin_pool,
        runtime_pool,
        &suffix,
        Some(&organization_id),
        29,
    )
    .await?;
    let other_account_id =
        order_support::create_account(runtime_pool, &platform.trust_domain_id, 41).await?;

    let now = Utc::now().naive_utc();
    let api_name = format!("api-{suffix}.test");
    let www_name = format!("www-{suffix}.test");
    let api_grant = order_support::create_grant(
        runtime_pool,
        &platform,
        &platform.account_id,
        &api_name,
        "approval-api-1",
        now + ChronoDuration::minutes(20),
    )
    .await?;
    let repeated_grant = order_support::create_grant(
        runtime_pool,
        &platform,
        &platform.account_id,
        &api_name,
        "approval-api-1",
        now + ChronoDuration::minutes(20),
    )
    .await?;
    ensure!(repeated_grant.id == api_grant.id);
    let changed_grant = order_support::create_grant(
        runtime_pool,
        &platform,
        &platform.account_id,
        &api_name,
        "approval-api-1",
        now + ChronoDuration::minutes(21),
    )
    .await
    .expect_err("same approval reference cannot change grant fields");
    ensure!(format!("{changed_grant:#}").contains("private_acme_dns_grant_approval_mismatch"));
    let www_grant = order_support::create_grant(
        runtime_pool,
        &platform,
        &platform.account_id,
        &www_name,
        "approval-www-1",
        now + ChronoDuration::minutes(15),
    )
    .await?;
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;

    let request_names = [
        PrivateAcmeRequestedName {
            dns_name: &www_name,
            grant_id: &www_grant.id,
        },
        PrivateAcmeRequestedName {
            dns_name: &api_name,
            grant_id: &api_grant.id,
        },
    ];
    let request = CreatePrivateAcmeOrderParams {
        trust_domain_id: &platform.trust_domain_id,
        account_id: &platform.account_id,
        idempotency_key: "order-platform-1",
        names: &request_names,
    };
    let first = db::create_private_acme_order(runtime_pool, request).await?;
    verify_order_snapshot(&first, &platform, &api_grant.id, &www_grant.id).await?;

    let replay = db::create_private_acme_order(runtime_pool, request).await?;
    ensure!(
        replay.order.id == first.order.id,
        "exact replay must reuse the order"
    );
    ensure!(
        replay.names == first.names,
        "exact replay must preserve name bindings"
    );

    let later_request = CreatePrivateAcmeOrderParams {
        idempotency_key: "order-platform-2",
        ..request
    };
    let later = db::create_private_acme_order(runtime_pool, later_request).await?;
    ensure!(
        later.order.id != first.order.id,
        "a new idempotency key must permit a later order for the same names"
    );
    verify_organization_scope(runtime_pool, &organization, &organization_id, &suffix, now).await?;

    verify_idempotency_mismatch(runtime_pool, &platform, &first, &api_name).await?;
    verify_account_and_domain_isolation(
        runtime_pool,
        &platform,
        &organization,
        &api_grant.id,
        &other_account_id,
        &suffix,
    )
    .await?;
    verify_invalid_dns_names_and_profile_versions(runtime_pool, &platform, &api_name, now).await?;
    verify_expiry_and_replacement_grant(runtime_pool, &platform, &suffix).await?;
    verify_immutable_order(runtime_pool, &first.order.id).await?;
    verify_disabled_parent_rejections(admin_pool, runtime_pool, &platform, &suffix).await?;
    Ok(())
}

async fn verify_organization_scope(
    pool: &PgPool,
    setup: &DomainSetup,
    organization_id: &str,
    suffix: &str,
    approved_at: chrono::NaiveDateTime,
) -> Result<()> {
    let dns_name = format!("org-api-{suffix}.test");
    let grant = order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-organization-api-1",
        approved_at + ChronoDuration::minutes(12),
    )
    .await?;
    ensure!(grant.tenant_id.is_some());
    ensure!(grant.organization_id.as_deref() == Some(organization_id));
    let names = [PrivateAcmeRequestedName {
        dns_name: &dns_name,
        grant_id: &grant.id,
    }];
    let order = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            idempotency_key: "order-organization-1",
            names: &names,
        },
    )
    .await?;
    ensure!(order.order.tenant_id.is_some());
    ensure!(order.order.organization_id.as_deref() == Some(organization_id));
    Ok(())
}

async fn verify_order_snapshot(
    snapshot: &keylo::models::PrivateAcmeOrderSnapshot,
    setup: &DomainSetup,
    api_grant_id: &str,
    www_grant_id: &str,
) -> Result<()> {
    ensure!(snapshot.order.status == PRIVATE_ACME_ORDER_STATUS_PENDING);
    ensure!(snapshot.order.profile_id == setup.profile_id);
    ensure!(snapshot.order.profile_version == setup.profile_version);
    ensure!(snapshot.order.issuer_provider_id == setup.issuer_provider_id);
    ensure!(snapshot.names.len() == 2);
    ensure!(snapshot.names[0].dns_name < snapshot.names[1].dns_name);
    ensure!(snapshot
        .names
        .iter()
        .all(|name| name.authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING));
    ensure!(snapshot
        .names
        .iter()
        .any(|name| name.grant_id == api_grant_id));
    ensure!(snapshot
        .names
        .iter()
        .any(|name| name.grant_id == www_grant_id));
    ensure!(snapshot
        .order
        .names_snapshot
        .as_array()
        .is_some_and(|names| names.len() == 2));
    Ok(())
}

async fn verify_idempotency_mismatch(
    pool: &PgPool,
    setup: &DomainSetup,
    first: &keylo::models::PrivateAcmeOrderSnapshot,
    api_name: &str,
) -> Result<()> {
    let other_name = format!("other-{api_name}");
    let other_grant = order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &other_name,
        "approval-other-1",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let names = [PrivateAcmeRequestedName {
        dns_name: &other_name,
        grant_id: &other_grant.id,
    }];
    let error = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            idempotency_key: &first.order.idempotency_key,
            names: &names,
        },
    )
    .await
    .expect_err("changed request must not reuse an idempotency key");
    ensure!(format!("{error:#}").contains("private_acme_order_idempotency_mismatch"));
    let existing = db::get_private_acme_order(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &first.order.id,
    )
    .await?
    .context("original idempotent order should remain unchanged")?;
    ensure!(existing.order == first.order);
    ensure!(existing.names == first.names);
    Ok(())
}

async fn verify_invalid_dns_names_and_profile_versions(
    pool: &PgPool,
    setup: &DomainSetup,
    valid_name: &str,
    grant_expiry: chrono::NaiveDateTime,
) -> Result<()> {
    for (index, dns_name) in [
        "Upper.example.test",
        "*.example.test",
        "example.test.",
        "127.0.0.1",
        "bad_name.example.test",
    ]
    .into_iter()
    .enumerate()
    {
        let error = order_support::create_grant(
            pool,
            setup,
            &setup.account_id,
            dns_name,
            &format!("approval-invalid-name-{index}"),
            grant_expiry + ChronoDuration::minutes(1),
        )
        .await
        .expect_err("noncanonical DNS names must be rejected");
        ensure!(format!("{error:#}").contains("private_acme_dns_name_not_canonical"));
    }

    let error = db::create_private_acme_dns_grant(
        pool,
        CreatePrivateAcmeDnsGrantParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            profile_id: &setup.profile_id,
            profile_version: setup.profile_version + 1,
            issuer_provider_id: &setup.issuer_provider_id,
            dns_name: valid_name,
            approval_reference: "approval-wrong-profile-version",
            approved_by: "test-reviewer",
            expires_at: grant_expiry + ChronoDuration::minutes(1),
        },
    )
    .await
    .expect_err("grant must bind the exact active profile version");
    ensure!(format!("{error:#}").contains("private_acme_profile_scope_or_version_mismatch"));
    Ok(())
}

async fn verify_account_and_domain_isolation(
    pool: &PgPool,
    platform: &DomainSetup,
    organization: &DomainSetup,
    grant_id: &str,
    other_account_id: &str,
    suffix: &str,
) -> Result<()> {
    let name = format!("api-{suffix}.test");
    let names = [PrivateAcmeRequestedName {
        dns_name: &name,
        grant_id,
    }];
    let cross_account = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &platform.trust_domain_id,
            account_id: other_account_id,
            idempotency_key: "cross-account-order",
            names: &names,
        },
    )
    .await
    .expect_err("another account cannot use this DNS grant");
    ensure!(format!("{cross_account:#}").contains("private_acme_dns_grant_scope_mismatch"));

    let cross_domain = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &organization.trust_domain_id,
            account_id: &organization.account_id,
            idempotency_key: "cross-domain-order",
            names: &names,
        },
    )
    .await
    .expect_err("another trust domain cannot use this DNS grant");
    ensure!(format!("{cross_domain:#}").contains("private_acme_dns_grant_scope_mismatch"));

    let wrong_name = [PrivateAcmeRequestedName {
        dns_name: "unexpected-name.test",
        grant_id,
    }];
    let mismatch = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &platform.trust_domain_id,
            account_id: &platform.account_id,
            idempotency_key: "wrong-name-order",
            names: &wrong_name,
        },
    )
    .await
    .expect_err("a grant must authorize the exact DNS name");
    ensure!(format!("{mismatch:#}").contains("private_acme_dns_grant_name_mismatch"));
    Ok(())
}

async fn verify_expiry_and_replacement_grant(
    pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("short-{suffix}.test");
    let grant = order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-short-1",
        Utc::now().naive_utc() + ChronoDuration::seconds(2),
    )
    .await?;
    let names = [PrivateAcmeRequestedName {
        dns_name: &dns_name,
        grant_id: &grant.id,
    }];
    let request = CreatePrivateAcmeOrderParams {
        trust_domain_id: &setup.trust_domain_id,
        account_id: &setup.account_id,
        idempotency_key: "order-short-lived",
        names: &names,
    };
    let expiring = db::create_private_acme_order(pool, request).await?;
    tokio::time::sleep(Duration::from_millis(2200)).await;

    let replay = db::create_private_acme_order(pool, request)
        .await
        .expect_err("expired idempotent replay must not extend the order");
    ensure!(format!("{replay:#}").contains("private_acme_order_expired"));
    let fresh_key = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            idempotency_key: "order-short-lived-retry",
            ..request
        },
    )
    .await
    .expect_err("a new order cannot use an expired DNS grant");
    ensure!(format!("{fresh_key:#}").contains("private_acme_dns_grant_expired"));

    let renewed = order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-short-renewed",
        Utc::now().naive_utc() + ChronoDuration::minutes(5),
    )
    .await?;
    let renewed_names = [PrivateAcmeRequestedName {
        dns_name: &dns_name,
        grant_id: &renewed.id,
    }];
    let next_order = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            idempotency_key: "order-short-lived-new-approval",
            names: &renewed_names,
        },
    )
    .await?;
    ensure!(next_order.order.id != expiring.order.id);
    Ok(())
}

async fn verify_immutable_order(pool: &PgPool, order_id: &str) -> Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let error = sqlx::query("UPDATE private_acme_orders SET request_digest = $2 WHERE id = $1")
        .bind(order_id)
        .bind("0".repeat(64))
        .execute(&mut *transaction)
        .await
        .expect_err("order snapshot must not be updated");
    ensure!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .is_some_and(|code| code == "55000"),
        "immutable order trigger must reject update"
    );
    transaction.rollback().await?;
    Ok(())
}

async fn verify_disabled_parent_rejections(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let account_id =
        order_support::create_account(runtime_pool, &setup.trust_domain_id, 107).await?;
    let dns_name = format!("disabled-account-{suffix}.test");
    let grant = order_support::create_grant(
        runtime_pool,
        setup,
        &account_id,
        &dns_name,
        "approval-disabled-account",
        Utc::now().naive_utc() + ChronoDuration::minutes(5),
    )
    .await?;
    db::update_private_acme_account(
        runtime_pool,
        UpdatePrivateAcmeAccountParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            contacts: None,
            deactivate: true,
        },
    )
    .await?
    .context("test ACME account should deactivate")?;
    let names = [PrivateAcmeRequestedName {
        dns_name: &dns_name,
        grant_id: &grant.id,
    }];
    let account_error = db::create_private_acme_order(
        runtime_pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            idempotency_key: "disabled-account-order",
            names: &names,
        },
    )
    .await
    .expect_err("deactivated accounts cannot create orders");
    ensure!(format!("{account_error:#}").contains("private_acme_account_not_active"));

    let disabled_domain =
        order_support::create_domain_setup(admin_pool, runtime_pool, suffix, None, 101).await?;
    let disabled_name = format!("disabled-domain-{suffix}.test");
    let disabled_grant = order_support::create_grant(
        runtime_pool,
        &disabled_domain,
        &disabled_domain.account_id,
        &disabled_name,
        "approval-disabled-domain",
        Utc::now().naive_utc() + ChronoDuration::minutes(5),
    )
    .await?;
    db::disable_trust_domain(admin_pool, &disabled_domain.trust_domain_id)
        .await?
        .context("test trust domain should disable")?;
    let domain_names = [PrivateAcmeRequestedName {
        dns_name: &disabled_name,
        grant_id: &disabled_grant.id,
    }];
    let domain_error = db::create_private_acme_order(
        runtime_pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &disabled_domain.trust_domain_id,
            account_id: &disabled_domain.account_id,
            idempotency_key: "disabled-domain-order",
            names: &domain_names,
        },
    )
    .await
    .expect_err("disabled trust domains cannot create orders");
    ensure!(format!("{domain_error:#}").contains("private_acme_trust_domain_not_active"));
    Ok(())
}
