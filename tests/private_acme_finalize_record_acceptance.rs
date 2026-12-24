//! PostgreSQL 17 acceptance for idempotent private ACME finalize admission.

#[path = "support/private_acme_finalize.rs"]
mod finalize_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreatePrivateAcmeOrderParams, CreatePrivateAcmeProtocolOrderParams,
        PrivateAcmeAuthorizationOutcome, PrivateAcmeRequestedName, UpdatePrivateAcmeAccountParams,
        PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme_finalize::verify_acme_finalize_csr,
};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::{str::FromStr, time::Duration};
use uuid::Uuid;

const FINALIZE_MIGRATION: &str =
    include_str!("../migrations/20261226000000_add_private_acme_finalize_admission.sql");

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_finalize_record_acceptance.sh"]
async fn private_acme_finalize_admission_is_idempotent_and_atomic() -> Result<()> {
    let prefix = "keylo_private_acme_finalize_record";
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
    let role = format!("acme_fin_rec_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let result = run_record_acceptance(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        result
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_record_acceptance(admin_pool: &PgPool, runtime_pool: &PgPool) -> Result<()> {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_id = order_support::create_organization(admin_pool, &suffix).await?;
    let setup = order_support::create_domain_setup(
        admin_pool,
        runtime_pool,
        &suffix,
        Some(&organization_id),
        111,
    )
    .await?;
    let first_name = format!("receipt-{suffix}.test");
    let first_order = create_ready_order(
        runtime_pool,
        &setup,
        &first_name,
        ChronoDuration::minutes(20),
    )
    .await?;
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;
    let shared_key = finalize_support::p384_key()?;
    let first_csr = signed_csr(&shared_key, &first_name, None)?;
    let alternate_csr = signed_csr(&shared_key, &first_name, Some(&first_name))?;
    ensure!(
        first_csr.request().public_key_sha256() == alternate_csr.request().public_key_sha256()
            && first_csr.request().request_sha256() != alternate_csr.request().request_sha256(),
        "test CSRs must share a public key and differ as DER requests"
    );

    let activity_before = issuance_and_audit_counts(admin_pool).await?;
    let admitted = record(runtime_pool, &setup, &first_order, &first_csr).await?;
    let replay = record(runtime_pool, &setup, &first_order, &first_csr).await?;
    ensure!(
        admitted == replay,
        "exact retry must return the stored receipt"
    );
    ensure!(admitted.request_sha256 == first_csr.request().request_sha256());
    ensure!(admitted.public_key_sha256 == first_csr.request().public_key_sha256());
    ensure!(count_admissions(admin_pool, &first_order).await? == 1);
    ensure!(
        count_admissions(runtime_pool, &first_order).await? == 0,
        "forced RLS must hide finalize admission rows without explicit scope"
    );

    verify_migration_replay(
        admin_pool,
        runtime_pool,
        &setup,
        &first_order,
        &first_csr,
        &admitted,
    )
    .await?;
    verify_different_csr_is_rejected(
        runtime_pool,
        admin_pool,
        &setup,
        &first_order,
        &alternate_csr,
    )
    .await?;
    verify_concurrent_same_csr(runtime_pool, &setup, &first_order, &first_csr, &admitted).await?;
    verify_concurrent_different_csr(admin_pool, runtime_pool, &setup, &suffix).await?;
    verify_rollback_then_retry(admin_pool, runtime_pool, &setup, &suffix).await?;
    verify_wrong_scope_and_incomplete_orders(runtime_pool, admin_pool, &setup, &suffix).await?;
    verify_legacy_order_is_rejected(runtime_pool, &setup, &suffix).await?;
    verify_expired_order_is_rejected(admin_pool, runtime_pool, &setup, &suffix).await?;
    verify_deactivated_account_is_rejected(runtime_pool, &setup, &first_order, &first_csr).await?;
    ensure!(issuance_and_audit_counts(admin_pool).await? == activity_before);
    Ok(())
}

async fn create_ready_order(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    dns_name: &str,
    lifetime: ChronoDuration,
) -> Result<String> {
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        dns_name,
        &format!("admission-{dns_name}"),
        Utc::now().naive_utc() + lifetime,
    )
    .await?;
    let order = db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: &[dns_name.to_owned()],
        },
    )
    .await?;
    let ready = db::record_private_acme_authorization_outcome(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        dns_name,
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    ensure!(ready.order.status == PRIVATE_ACME_ORDER_STATUS_READY);
    Ok(ready.order.id)
}

fn signed_csr(
    key: &KeyPair,
    dns_name: &str,
    common_name: Option<&str>,
) -> Result<keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr> {
    let mut params = CertificateParams::new(vec![dns_name.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    if let Some(common_name) = common_name {
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
    }
    let der = finalize_support::csr_from_params_with_key(params, key)?;
    verify_acme_finalize_csr(&der)
}

async fn record(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<keylo::models::PrivateAcmeFinalizeAdmission> {
    db::private_acme_finalize::record_private_acme_finalize_request(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
    )
    .await
}

async fn verify_migration_replay(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
    expected: &keylo::models::PrivateAcmeFinalizeAdmission,
) -> Result<()> {
    for _ in 0..2 {
        sqlx::raw_sql(sqlx::AssertSqlSafe(FINALIZE_MIGRATION))
            .execute(admin_pool)
            .await?;
    }
    ensure!(record(runtime_pool, setup, order_id, csr).await? == *expected);
    Ok(())
}

async fn verify_different_csr_is_rejected(
    runtime_pool: &PgPool,
    admin_pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    alternate_csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    let before = count_admissions(admin_pool, order_id).await?;
    let error = record(runtime_pool, setup, order_id, alternate_csr)
        .await
        .expect_err("a different CSR DER must not reuse the admitted order");
    ensure!(format!("{error:#}").contains("private_acme_finalize_request_conflict"));
    ensure!(count_admissions(admin_pool, order_id).await? == before);
    Ok(())
}

async fn verify_concurrent_same_csr(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
    expected: &keylo::models::PrivateAcmeFinalizeAdmission,
) -> Result<()> {
    let (first, second) = tokio::join!(
        record(pool, setup, order_id, csr),
        record(pool, setup, order_id, csr)
    );
    ensure!(first? == *expected);
    ensure!(second? == *expected);
    Ok(())
}

async fn verify_concurrent_different_csr(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("race-{suffix}.test");
    let order_id =
        create_ready_order(runtime_pool, setup, &dns_name, ChronoDuration::minutes(20)).await?;
    let key = finalize_support::p384_key()?;
    let first_csr = signed_csr(&key, &dns_name, None)?;
    let second_csr = signed_csr(&key, &dns_name, Some(&dns_name))?;
    let (first, second) = tokio::join!(
        record(runtime_pool, setup, &order_id, &first_csr),
        record(runtime_pool, setup, &order_id, &second_csr)
    );
    ensure!(usize::from(first.is_ok()) + usize::from(second.is_ok()) == 1);
    let conflict = first.err().or_else(|| second.err());
    ensure!(conflict.is_some_and(|error| {
        format!("{error:#}").contains("private_acme_finalize_request_conflict")
    }));
    ensure!(count_admissions(admin_pool, &order_id).await? == 1);
    Ok(())
}

async fn verify_rollback_then_retry(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("rollback-{suffix}.test");
    let order_id =
        create_ready_order(runtime_pool, setup, &dns_name, ChronoDuration::minutes(20)).await?;
    let der = finalize_support::instant_acme_shape_csr(vec![dns_name])?;
    let csr = verify_acme_finalize_csr(&der)?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"CREATE OR REPLACE FUNCTION private_acme_test_reject_finalize_commit()
           RETURNS TRIGGER LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'private_acme_test_commit_abort' USING ERRCODE = 'P0001';
           END
           $$;
           CREATE CONSTRAINT TRIGGER trg_private_acme_test_reject_finalize_commit
           AFTER INSERT ON private_acme_finalize_admissions
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
           EXECUTE FUNCTION private_acme_test_reject_finalize_commit();"#,
    ))
    .execute(admin_pool)
    .await?;
    let failed_commit = record(runtime_pool, setup, &order_id, &csr).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"DROP TRIGGER IF EXISTS trg_private_acme_test_reject_finalize_commit
           ON private_acme_finalize_admissions;
           DROP FUNCTION IF EXISTS private_acme_test_reject_finalize_commit();"#,
    ))
    .execute(admin_pool)
    .await?;
    ensure!(format!(
        "{:#}",
        failed_commit.expect_err("commit trigger must roll back receipt")
    )
    .contains("private_acme_test_commit_abort"));
    ensure!(count_admissions(admin_pool, &order_id).await? == 0);
    let persisted = record(runtime_pool, setup, &order_id, &csr).await?;
    ensure!(persisted.request_sha256 == csr.request().request_sha256());
    ensure!(record(runtime_pool, setup, &order_id, &csr).await? == persisted);
    Ok(())
}

async fn verify_wrong_scope_and_incomplete_orders(
    runtime_pool: &PgPool,
    admin_pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let ready_name = format!("scope-{suffix}.test");
    let ready_id = create_ready_order(
        runtime_pool,
        setup,
        &ready_name,
        ChronoDuration::minutes(20),
    )
    .await?;
    let csr_der = finalize_support::instant_acme_shape_csr(vec![ready_name.clone()])?;
    let csr = verify_acme_finalize_csr(&csr_der)?;
    let other_account =
        order_support::create_account(runtime_pool, &setup.trust_domain_id, 241).await?;
    let wrong_scope = db::private_acme_finalize::record_private_acme_finalize_request(
        runtime_pool,
        &setup.trust_domain_id,
        &other_account,
        &ready_id,
        &csr,
    )
    .await
    .expect_err("another account cannot admit this order");
    ensure!(format!("{wrong_scope:#}").contains("private_acme_order_not_found"));
    ensure!(count_admissions(admin_pool, &ready_id).await? == 0);

    let pending_name = format!("pending-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        setup,
        &setup.account_id,
        &pending_name,
        "admission-pending-order",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let pending = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: std::slice::from_ref(&pending_name),
        },
    )
    .await?;
    let pending_der = finalize_support::instant_acme_shape_csr(vec![pending_name])?;
    let pending_csr = verify_acme_finalize_csr(&pending_der)?;
    let error = record(runtime_pool, setup, &pending.order.id, &pending_csr)
        .await
        .expect_err("unfinished DNS authorization cannot be admitted");
    ensure!(format!("{error:#}").contains("private_acme_finalize_order_not_ready"));
    ensure!(count_admissions(admin_pool, &pending.order.id).await? == 0);
    Ok(())
}

async fn verify_legacy_order_is_rejected(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("legacy-{suffix}.test");
    let grant = order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        "admission-legacy-order",
        Utc::now().naive_utc() + ChronoDuration::minutes(20),
    )
    .await?;
    let requested_name = PrivateAcmeRequestedName {
        dns_name: &dns_name,
        grant_id: &grant.id,
    };
    let legacy = db::create_private_acme_order(
        pool,
        CreatePrivateAcmeOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            idempotency_key: "legacy-finalize-admission",
            names: std::slice::from_ref(&requested_name),
        },
    )
    .await?;
    let der = finalize_support::instant_acme_shape_csr(vec![dns_name])?;
    let csr = verify_acme_finalize_csr(&der)?;
    let error = record(pool, setup, &legacy.order.id, &csr)
        .await
        .expect_err("legacy non-protocol orders cannot be finalized through ACME");
    ensure!(format!("{error:#}").contains("private_acme_order_not_found"));
    Ok(())
}

async fn verify_expired_order_is_rejected(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let dns_name = format!("expired-{suffix}.test");
    let order_id =
        create_ready_order(runtime_pool, setup, &dns_name, ChronoDuration::seconds(10)).await?;
    let der = finalize_support::instant_acme_shape_csr(vec![dns_name])?;
    let csr = verify_acme_finalize_csr(&der)?;
    tokio::time::sleep(Duration::from_secs(11)).await;
    let error = record(runtime_pool, setup, &order_id, &csr)
        .await
        .expect_err("expired order cannot be admitted");
    ensure!(format!("{error:#}").contains("private_acme_finalize_order_expired"));
    ensure!(count_admissions(admin_pool, &order_id).await? == 0);
    Ok(())
}

async fn verify_deactivated_account_is_rejected(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    db::update_private_acme_account(
        runtime_pool,
        UpdatePrivateAcmeAccountParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            contacts: None,
            deactivate: true,
        },
    )
    .await?;
    let error = record(runtime_pool, setup, order_id, csr)
        .await
        .expect_err("deactivated account cannot retry an admission");
    ensure!(format!("{error:#}").contains("private_acme_account_not_active"));
    Ok(())
}

async fn issuance_and_audit_counts(pool: &PgPool) -> Result<(i64, i64)> {
    let issuance: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates")
        .fetch_one(pool)
        .await?;
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(pool)
        .await?;
    Ok((issuance, audit))
}

async fn count_admissions(pool: &PgPool, order_id: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_finalize_admissions WHERE order_id = $1",
    )
    .bind(order_id)
    .fetch_one(pool)
    .await?)
}
