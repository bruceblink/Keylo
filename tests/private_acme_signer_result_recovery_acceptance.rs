#![cfg(unix)]

//! PostgreSQL 17 and restarted signer process result-recovery acceptance.

#[path = "support/private_acme_finalize.rs"]
mod finalize_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/private_acme_signer_result_recovery_cases.rs"]
mod recovery_cases;
#[path = "support/private_acme_recovery_test_database.rs"]
mod recovery_database;
#[path = "support/private_acme_signer_result_store.rs"]
mod result_store;
#[path = "support/private_acme_signer_process.rs"]
mod signer_process;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::Result;
use keylo::db;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_signer_result_recovery_acceptance.sh"]
async fn acme_signer_results_recover_without_resending_sign_requests() -> Result<()> {
    let prefix = "keylo_private_acme_signer_result_recovery";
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
    let role = format!("acme_recover_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let result = recovery_cases::run_recovery_acceptance(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        result
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}
