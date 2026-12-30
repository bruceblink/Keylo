//! PostgreSQL and product HTTP acceptance for platform renewal recovery.

#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_business_mfa.rs"]
mod business_mfa;
#[path = "support/keylo_console_renewal_recovery_cases.rs"]
mod cases;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_renewal_recovery_dual_actor.rs"]
mod dual_actor;
#[path = "support/keylo_console_dual_sign_in.rs"]
mod dual_sign_in;
#[path = "support/keylo_console_renewal_recovery_expiry.rs"]
mod expiry;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[cfg(unix)]
#[path = "support/renewal_console_normal_acceptance.rs"]
mod normal_case;
#[cfg(unix)]
#[path = "support/renewal_issuer_process.rs"]
mod renewal_issuer_process;
#[path = "support/keylo_console_renewal_recovery_http.rs"]
mod requests;
#[cfg(unix)]
#[path = "support/renewal_runtime_fixture.rs"]
mod runtime_fixture;
#[path = "support/keylo_console_renewal_recovery_seed.rs"]
mod seed;
#[cfg(unix)]
#[path = "support/renewal_console_recovery_acceptance.rs"]
mod worker_case;

use anyhow::Result;
use axum::Router;
use keylo::{config::Config, keylo_console, state::AppState};
use sqlx::PgPool;
use std::sync::Arc;

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_renewal_recovery_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        cases::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_renewal_recovery_expiry() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        expiry::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_renewal_recovery_audit_migration() -> Result<()> {
    database::with_database(|admin, _| async move { cases::migration(&admin).await }).await
}

#[cfg(unix)]
#[tokio::test]
async fn renewal_csr_process() -> Result<()> {
    runtime_fixture::serve_csr_process().await
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17, OpenSSL and Unix sockets"]
async fn product_console_recovery_uses_original_ca_result_once() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        worker_case::exercise(&admin, &runtime).await
    })
    .await
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17, OpenSSL and Unix sockets"]
async fn product_console_normal_renewal_uses_ca_result_once() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        normal_case::exercise(&admin, &runtime).await
    })
    .await
}
