//! PostgreSQL 17 acceptance for the read-only private ACME finalize preflight.

#[path = "support/private_acme_finalize.rs"]
mod finalize_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreatePrivateAcmeProtocolOrderParams, PrivateAcmeAuthorizationOutcome,
        UpdatePrivateAcmeAccountParams, PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme_finalize::verify_acme_finalize_csr,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::{str::FromStr, time::Duration};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_finalize_preflight_acceptance.sh"]
async fn private_acme_finalize_preflight_revalidates_live_ready_order_without_writes() -> Result<()>
{
    let prefix = "keylo_private_acme_finalize";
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
    let role = format!("keylo_acme_finalize_runtime_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let result = run_finalize_acceptance(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        result
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_finalize_acceptance(admin_pool: &PgPool, runtime_pool: &PgPool) -> Result<()> {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_id = order_support::create_organization(admin_pool, &suffix).await?;
    let setup = order_support::create_domain_setup(
        admin_pool,
        runtime_pool,
        &suffix,
        Some(&organization_id),
        89,
    )
    .await?;
    let names = vec![format!("api-{suffix}.test"), format!("www-{suffix}.test")];
    let order_id =
        create_ready_order(runtime_pool, &setup, &names, ChronoDuration::minutes(30)).await?;
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;
    let order = db::get_private_acme_order(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order_id,
    )
    .await?
    .context("ready order must be visible to its account")?;
    ensure!(order.order.status == PRIVATE_ACME_ORDER_STATUS_READY);

    let csr_der = finalize_support::instant_acme_shape_csr(names.clone())?;
    let csr = verify_acme_finalize_csr(&csr_der)?;
    let before = count_issuance_and_audit_rows(admin_pool).await?;
    let accepted = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        &csr,
    )
    .await?;
    ensure!(accepted.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
    ensure!(accepted.names == order.names);
    ensure!(
        accepted.csr.request().subject().is_empty(),
        "standard SAN-only CSR subject must remain unchanged"
    );
    ensure!(count_issuance_and_audit_rows(admin_pool).await? == before);
    ensure_order_unchanged(admin_pool, &order.order.id, &order.order.updated_at).await?;

    verify_mismatched_csr_is_read_only(runtime_pool, admin_pool, &setup, &order.order.id, &names)
        .await?;
    verify_wrong_account_is_rejected(runtime_pool, &setup, &order.order.id, &csr).await?;
    verify_pending_order_is_rejected(runtime_pool, &setup, &suffix).await?;
    verify_expired_order_is_rejected(admin_pool, runtime_pool, &setup, &suffix).await?;
    verify_disabled_profile_is_rejected(admin_pool, runtime_pool, &setup, &order.order.id, &csr)
        .await?;
    verify_disabled_issuer_is_rejected(admin_pool, runtime_pool, &suffix).await?;
    verify_deactivated_account_is_rejected(runtime_pool, &setup, &order.order.id, &csr).await?;
    verify_disabled_domain_is_rejected(admin_pool, runtime_pool, &setup, &order.order.id, &csr)
        .await?;
    ensure!(count_issuance_and_audit_rows(admin_pool).await? == before);
    Ok(())
}

async fn create_ready_order(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    names: &[String],
    grant_lifetime: ChronoDuration,
) -> Result<String> {
    for name in names {
        order_support::create_grant(
            pool,
            setup,
            &setup.account_id,
            name,
            &format!("approval-{name}"),
            Utc::now().naive_utc() + grant_lifetime,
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
    for name in names {
        let updated = db::record_private_acme_authorization_outcome(
            pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &order.order.id,
            name,
            PrivateAcmeAuthorizationOutcome::Valid,
        )
        .await?;
        if name == names.last().expect("nonempty order names") {
            ensure!(updated.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
        }
    }
    Ok(order.order.id)
}

async fn verify_mismatched_csr_is_read_only(
    runtime_pool: &PgPool,
    admin_pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    names: &[String],
) -> Result<()> {
    let mismatch = finalize_support::instant_acme_shape_csr(vec![names[0].clone()])?;
    let mismatch = verify_acme_finalize_csr(&mismatch)?;
    let state_before = order_state(admin_pool, order_id).await?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        &mismatch,
    )
    .await
    .expect_err("the CSR must name the full order set");
    ensure!(format!("{error:#}").contains("identifier_set_mismatch"));
    ensure!(order_state(admin_pool, order_id).await? == state_before);
    Ok(())
}

async fn verify_wrong_account_is_rejected(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    let other_account = order_support::create_account(pool, &setup.trust_domain_id, 229).await?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        pool,
        &setup.trust_domain_id,
        &other_account,
        order_id,
        csr,
    )
    .await
    .expect_err("an account cannot finalize another account's order");
    ensure!(format!("{error:#}").contains("private_acme_order_not_found"));
    Ok(())
}

async fn verify_pending_order_is_rejected(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let name = format!("pending-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &name,
        "approval-pending-finalize",
        Utc::now().naive_utc() + ChronoDuration::minutes(20),
    )
    .await?;
    let order = db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: std::slice::from_ref(&name),
        },
    )
    .await?;
    let csr = finalize_support::instant_acme_shape_csr(vec![name])?;
    let csr = verify_acme_finalize_csr(&csr)?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        &csr,
    )
    .await
    .expect_err("pending orders cannot be finalized");
    ensure!(format!("{error:#}").contains("order_not_ready"));
    Ok(())
}

async fn verify_expired_order_is_rejected(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let name = format!("expires-{suffix}.test");
    let order_id = create_ready_order(
        runtime_pool,
        setup,
        std::slice::from_ref(&name),
        ChronoDuration::seconds(10),
    )
    .await?;
    let csr_der = finalize_support::instant_acme_shape_csr(vec![name])?;
    let csr = verify_acme_finalize_csr(&csr_der)?;
    tokio::time::sleep(Duration::from_secs(11)).await;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order_id,
        &csr,
    )
    .await
    .expect_err("expired grant and order must block finalize preflight");
    ensure!(format!("{error:#}").contains("private_acme_finalize_order_expired"));
    let order_status: String =
        sqlx::query_scalar("SELECT status FROM private_acme_orders WHERE id = $1")
            .bind(&order_id)
            .fetch_one(admin_pool)
            .await?;
    ensure!(order_status == PRIVATE_ACME_ORDER_STATUS_READY);
    Ok(())
}

async fn verify_disabled_profile_is_rejected(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    sqlx::query("UPDATE certificate_profiles SET status = 'retired' WHERE id = $1")
        .bind(&setup.profile_id)
        .execute(admin_pool)
        .await?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
    )
    .await
    .expect_err("a retired certificate profile must block finalize preflight");
    ensure!(format!("{error:#}").contains("private_acme_server_profile_not_active"));
    Ok(())
}

async fn verify_disabled_issuer_is_rejected(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
) -> Result<()> {
    let issuer_suffix = format!("{suffix}-issuer");
    let setup =
        order_support::create_domain_setup(admin_pool, runtime_pool, &issuer_suffix, None, 97)
            .await?;
    let name = format!("issuer-{suffix}.test");
    let order_id = create_ready_order(
        runtime_pool,
        &setup,
        std::slice::from_ref(&name),
        ChronoDuration::minutes(20),
    )
    .await?;
    let csr_der = finalize_support::instant_acme_shape_csr(vec![name])?;
    let csr = verify_acme_finalize_csr(&csr_der)?;
    sqlx::query("UPDATE issuer_providers SET status = 'disabled' WHERE id = $1")
        .bind(&setup.issuer_provider_id)
        .execute(admin_pool)
        .await?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order_id,
        &csr,
    )
    .await
    .expect_err("a disabled issuer must block finalize preflight");
    ensure!(format!("{error:#}").contains("private_acme_issuer_not_available"));
    Ok(())
}

async fn verify_deactivated_account_is_rejected(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    db::update_private_acme_account(
        pool,
        UpdatePrivateAcmeAccountParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            contacts: None,
            deactivate: true,
        },
    )
    .await?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
    )
    .await
    .expect_err("a deactivated account must not finalize an existing order");
    ensure!(format!("{error:#}").contains("private_acme_account_not_active"));
    Ok(())
}

async fn verify_disabled_domain_is_rejected(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    db::disable_trust_domain(admin_pool, &setup.trust_domain_id)
        .await?
        .context("test trust domain should disable")?;
    let error = db::private_acme_finalize::validate_private_acme_finalize_preflight(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
    )
    .await
    .expect_err("a disabled trust domain must block finalize preflight");
    ensure!(format!("{error:#}").contains("private_acme_trust_domain_not_active"));
    Ok(())
}

async fn count_issuance_and_audit_rows(pool: &PgPool) -> Result<(i64, i64)> {
    let issuance: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates")
        .fetch_one(pool)
        .await?;
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(pool)
        .await?;
    Ok((issuance, audit))
}

async fn order_state(pool: &PgPool, order_id: &str) -> Result<(String, chrono::NaiveDateTime)> {
    Ok(
        sqlx::query_as("SELECT status, updated_at FROM private_acme_orders WHERE id = $1")
            .bind(order_id)
            .fetch_one(pool)
            .await?,
    )
}

async fn ensure_order_unchanged(
    pool: &PgPool,
    order_id: &str,
    updated_at: &chrono::NaiveDateTime,
) -> Result<()> {
    let (status, current_updated_at) = order_state(pool, order_id).await?;
    ensure!(status == PRIVATE_ACME_ORDER_STATUS_READY);
    ensure!(&current_updated_at == updated_at);
    Ok(())
}
