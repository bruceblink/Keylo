//! PostgreSQL acceptance for the platform certificate renewal alert directory.

#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_platform_renewal_alerts_pg_cases.rs"]
mod cases;
#[path = "support/keylo_console_certificates.rs"]
mod certificates;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_platform_renewal_alerts_pg_seed.rs"]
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
async fn platform_renewal_alerts_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        let data = seed::create(&fixture).await?;
        cases::access(&fixture, &runtime).await?;
        cases::directory(&fixture, &data).await?;
        cases::queries(&fixture).await?;
        cases::permissions(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn existing_platform_certificates_directory_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        certificates::check(&fixture).await
    })
    .await
}
