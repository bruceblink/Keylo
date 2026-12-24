//! PostgreSQL 17 and local DNS acceptance for private ACME DNS-01 proof state.

#[path = "support/private_acme_dns_proof.rs"]
mod dns_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/private_acme_dns_proof_test_support.rs"]
mod proof_test_support;
#[path = "support/private_acme_dns_proof_protocol_cases.rs"]
mod protocol_cases;
#[path = "support/private_acme_dns_proof_state_cases.rs"]
mod state_cases;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::Result;
use keylo::db;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

const DNS_CHALLENGE_MIGRATION: &str =
    include_str!("../migrations/20261225230000_add_private_acme_dns_challenge_state.sql");

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_dns_proof_acceptance.sh"]
async fn private_acme_dns01_uses_exact_live_order_scope_and_recoverable_claims() -> Result<()> {
    let prefix = "keylo_private_acme_dns_proof";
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
    sqlx::raw_sql(sqlx::AssertSqlSafe(DNS_CHALLENGE_MIGRATION))
        .execute(admin_pool)
        .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(DNS_CHALLENGE_MIGRATION))
        .execute(admin_pool)
        .await?;
    let role = format!("keylo_acme_dns_proof_runtime_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result: Result<()> = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let setup =
            order_support::create_domain_setup(admin_pool, &runtime_pool, &suffix, None, 71)
                .await?;
        protocol_cases::valid_multi_name_completion(admin_pool, &runtime_pool, &setup, &suffix)
            .await?;
        protocol_cases::wrong_txt_and_cname_are_rejected(&runtime_pool, &setup, &suffix).await?;
        protocol_cases::resolver_timeout_recovers(&runtime_pool, &setup, &suffix).await?;
        state_cases::crashed_claim_recovery_and_attempt_limit(&runtime_pool, &setup, &suffix)
            .await?;
        state_cases::expired_proof_does_not_advance_order(&runtime_pool, &setup, &suffix).await?;
        state_cases::disabled_parent_does_not_accept_late_result(
            admin_pool,
            &runtime_pool,
            &suffix,
        )
        .await?;
        state_cases::organization_scope(admin_pool, &runtime_pool, &suffix).await?;
        runtime_pool.close().await;
        Ok(())
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}
