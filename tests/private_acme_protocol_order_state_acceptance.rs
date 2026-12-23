//! PostgreSQL 17 acceptance for RFC-facing private ACME order state.

#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/private_acme_protocol_order_cases.rs"]
mod protocol_cases;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreateCertificateProfileParams, CreatePrivateAcmeDnsGrantParams,
        CreatePrivateAcmeOrderParams, CreatePrivateAcmeProtocolOrderParams,
        PrivateAcmeAuthorizationOutcome, PrivateAcmeRequestedName,
        PRIVATE_ACME_AUTHORIZATION_STATUS_EXPIRED, PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID,
        PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING, PRIVATE_ACME_AUTHORIZATION_STATUS_VALID,
        PRIVATE_ACME_ORDER_STATUS_INVALID, PRIVATE_ACME_ORDER_STATUS_PENDING,
        PRIVATE_ACME_ORDER_STATUS_READY,
    },
};
use order_support::DomainSetup;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::{str::FromStr, time::Duration};
use uuid::Uuid;

const ORDER_TRANSITION_MIGRATION: &str =
    include_str!("../migrations/20261225220000_add_private_acme_protocol_order_state.sql");

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_protocol_order_state_acceptance.sh"]
async fn private_acme_protocol_order_state_uses_exact_live_grants() -> Result<()> {
    let prefix = "keylo_private_acme_protocol_order";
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
    sqlx::raw_sql(sqlx::AssertSqlSafe(ORDER_TRANSITION_MIGRATION))
        .execute(admin_pool)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(ORDER_TRANSITION_MIGRATION))
        .execute(admin_pool)
        .await?;

    let role = format!("keylo_acme_protocol_runtime_{}", Uuid::new_v4().simple());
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
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, &suffix, None, 37).await?;
    let dns_name = format!("api-{suffix}.test");
    let now = Utc::now().naive_utc();
    let first_grant = order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-protocol-first",
        now + ChronoDuration::minutes(20),
    )
    .await?;
    let later_grant = order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-protocol-later",
        now + ChronoDuration::minutes(25),
    )
    .await?;
    let names = vec![dns_name.clone()];
    let request = protocol_order_request(&setup, &names);

    let first = db::create_private_acme_protocol_order(runtime_pool, request).await?;
    ensure!(first.order.status == PRIVATE_ACME_ORDER_STATUS_PENDING);
    ensure!(first.names.len() == 1);
    ensure!(first.names[0].dns_name == dns_name);
    ensure!(first.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING);
    let mut selected_transaction = runtime_pool.begin().await?;
    db::set_global_scope(&mut selected_transaction).await?;
    let selected_id: String = sqlx::query_scalar(
        "SELECT id FROM private_acme_dns_grants
         WHERE trust_domain_id = $1 AND account_id = $2 AND dns_name = $3
         ORDER BY approved_at DESC, id ASC LIMIT 1",
    )
    .bind(&setup.trust_domain_id)
    .bind(&setup.account_id)
    .bind(&dns_name)
    .fetch_one(&mut *selected_transaction)
    .await?;
    selected_transaction.commit().await?;
    ensure!(
        first.names[0].grant_id == selected_id,
        "same-binding grants must use the stable latest-approval selection"
    );
    ensure!(selected_id == first_grant.id || selected_id == later_grant.id);
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;

    let replay = db::create_private_acme_protocol_order(runtime_pool, request).await?;
    ensure!(
        replay.order.id == first.order.id,
        "active exact replay must reuse order"
    );
    ensure!(replay.names == first.names);
    let valid = db::record_private_acme_authorization_outcome(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &first.order.id,
        &dns_name,
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    ensure!(valid.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
    ensure!(valid.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_VALID);
    verify_ready_order_cannot_return_to_pending(runtime_pool, &first.order.id).await?;
    verify_valid_authorization_cannot_return_to_pending(runtime_pool, &first.order.id, &dns_name)
        .await?;
    verify_ready_migration_replay(
        admin_pool,
        runtime_pool,
        &setup,
        &first.order.id,
        &selected_id,
    )
    .await?;

    verify_ambiguous_binding_is_rejected(admin_pool, runtime_pool, &setup, &suffix).await?;
    verify_invalid_order_can_be_retried(runtime_pool, &setup, &suffix).await?;
    verify_expired_order_can_be_replaced(runtime_pool, &setup, &suffix).await?;
    protocol_cases::verify_concurrent_request_reuses_one_order(runtime_pool, &setup, &suffix)
        .await?;
    protocol_cases::verify_account_domain_and_name_scope(admin_pool, runtime_pool, &setup, &suffix)
        .await?;
    protocol_cases::verify_disabled_parent_rejections(admin_pool, runtime_pool, &setup, &suffix)
        .await?;
    verify_organization_scope(admin_pool, runtime_pool, &suffix).await?;
    Ok(())
}

async fn verify_valid_authorization_cannot_return_to_pending(
    pool: &PgPool,
    order_id: &str,
    dns_name: &str,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let error = sqlx::query(
        "UPDATE private_acme_order_names SET authorization_status = 'pending'
         WHERE order_id = $1 AND dns_name = $2",
    )
    .bind(order_id)
    .bind(dns_name)
    .execute(&mut *transaction)
    .await
    .expect_err("valid authorization must not return to pending");
    ensure!(error
        .as_database_error()
        .and_then(|error| error.code())
        .is_some_and(|code| code == "55000"));
    transaction.rollback().await?;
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

async fn verify_ready_order_cannot_return_to_pending(pool: &PgPool, order_id: &str) -> Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let error = sqlx::query("UPDATE private_acme_orders SET status = 'pending' WHERE id = $1")
        .bind(order_id)
        .execute(&mut *transaction)
        .await
        .expect_err("ready orders must not move back to pending");
    ensure!(error
        .as_database_error()
        .and_then(|error| error.code())
        .is_some_and(|code| code == "55000"));
    transaction.rollback().await?;
    Ok(())
}

async fn verify_ready_migration_replay(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    ready_order_id: &str,
    grant_id: &str,
) -> Result<()> {
    let ready = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        ready_order_id,
    )
    .await?
    .context("ready order should be readable before migration replay")?;
    let legacy_name = ready.names[0].dns_name.clone();
    let legacy_names = [PrivateAcmeRequestedName {
        dns_name: &legacy_name,
        grant_id,
    }];
    let legacy = db::create_private_acme_order(
        runtime_pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            idempotency_key: "legacy-c-pending",
            names: &legacy_names,
        },
    )
    .await?;
    ensure!(legacy.order.status == PRIVATE_ACME_ORDER_STATUS_PENDING);

    sqlx::raw_sql(sqlx::AssertSqlSafe(ORDER_TRANSITION_MIGRATION))
        .execute(admin_pool)
        .await?;
    let ready = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        ready_order_id,
    )
    .await?
    .context("ready order should survive migration replay")?;
    let pending = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &legacy.order.id,
    )
    .await?
    .context("legacy pending order should survive migration replay")?;
    ensure!(ready.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
    ensure!(ready.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_VALID);
    ensure!(pending.order.status == PRIVATE_ACME_ORDER_STATUS_PENDING);
    ensure!(pending.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING);
    Ok(())
}

async fn verify_ambiguous_binding_is_rejected(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("ambiguous-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-binding-original",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let profile = db::create_certificate_profile(
        admin_pool,
        CreateCertificateProfileParams {
            trust_domain_id: &setup.trust_domain_id,
            name: "acme-server-profile-second-version",
            version: setup.profile_version + 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(admin_pool, &profile.id)
        .await?
        .context("second server profile should activate")?;
    db::create_private_acme_dns_grant(
        runtime_pool,
        CreatePrivateAcmeDnsGrantParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            profile_id: &profile.id,
            profile_version: setup.profile_version + 1,
            issuer_provider_id: &setup.issuer_provider_id,
            dns_name: &dns_name,
            approval_reference: "approval-binding-second-version",
            approved_by: "test-reviewer",
            expires_at: Utc::now().naive_utc() + ChronoDuration::minutes(10),
        },
    )
    .await?;
    let error = db::create_private_acme_protocol_order(
        runtime_pool,
        protocol_order_request(setup, &[dns_name]),
    )
    .await
    .expect_err("different live profile bindings must be rejected as ambiguous");
    ensure!(format!("{error:#}").contains("private_acme_dns_grant_binding_ambiguous"));
    Ok(())
}

async fn verify_invalid_order_can_be_retried(
    pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("retry-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-retry",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let names = vec![dns_name.clone()];
    let request = protocol_order_request(setup, &names);
    let first = db::create_private_acme_protocol_order(pool, request).await?;
    let invalid = db::record_private_acme_authorization_outcome(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &first.order.id,
        &dns_name,
        PrivateAcmeAuthorizationOutcome::Invalid,
    )
    .await?;
    ensure!(invalid.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    ensure!(invalid.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_INVALID);
    let retry = db::create_private_acme_protocol_order(pool, request).await?;
    ensure!(
        retry.order.id != first.order.id,
        "terminal order cannot lock future same-name requests"
    );
    Ok(())
}

async fn verify_expired_order_can_be_replaced(
    pool: &PgPool,
    setup: &DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("short-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-short-lived",
        Utc::now().naive_utc() + ChronoDuration::seconds(2),
    )
    .await?;
    let names = vec![dns_name.clone()];
    let first =
        db::create_private_acme_protocol_order(pool, protocol_order_request(setup, &names)).await?;
    tokio::time::sleep(Duration::from_millis(2200)).await;
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "approval-renewed",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let retry =
        db::create_private_acme_protocol_order(pool, protocol_order_request(setup, &names)).await?;
    ensure!(retry.order.id != first.order.id);
    ensure!(retry.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_PENDING);
    let expired = db::get_private_acme_order(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &first.order.id,
    )
    .await?
    .context("expired order should remain readable by its owner")?;
    ensure!(expired.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    ensure!(expired.names[0].authorization_status == PRIVATE_ACME_AUTHORIZATION_STATUS_EXPIRED);
    Ok(())
}

async fn verify_organization_scope(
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
        43,
    )
    .await?;
    let dns_name = format!("org-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-organization-protocol",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let snapshot = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &[dns_name],
        },
    )
    .await?;
    ensure!(snapshot.order.tenant_id.is_some());
    ensure!(snapshot.order.organization_id.as_deref() == Some(organization_id.as_str()));
    Ok(())
}
