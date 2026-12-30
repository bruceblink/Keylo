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
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_renewal_recovery_http.rs"]
mod requests;
#[path = "support/keylo_console_renewal_recovery_seed.rs"]
mod seed;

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
async fn platform_renewal_recovery_audit_migration() -> Result<()> {
    database::with_database(|admin, _| async move { cases::migration(&admin).await }).await
}
