//! Organization export jobs use the product router and a restricted database role.

#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_business_mfa.rs"]
mod business_mfa;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_export_http.rs"]
mod jobs;
#[path = "support/keylo_console_export_lifecycle.rs"]
mod lifecycle;
#[path = "support/keylo_console_export_recovery.rs"]
mod recovery;
#[path = "support/keylo_console_job_result_delete.rs"]
mod result_deletion;
#[path = "support/keylo_console_export_security.rs"]
mod security;

use anyhow::{Context, Result};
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
async fn dictionary_job_catalog_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime).await?;
        security::check_catalog(&actors).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn export_jobs_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare export actors")?;
        lifecycle::check(&actors, &runtime)
            .await
            .context("export lifecycle")?;
        security::check(&actors, &runtime)
            .await
            .context("export authorization")?;
        lifecycle::step_up(&actors)
            .await
            .context("export step-up")?;
        recovery::check(&actors, &admin, &runtime)
            .await
            .context("export worker recovery")?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn dictionary_job_result_deletion_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare cleanup actors")?;
        result_deletion::lifecycle(&fixture, &admin, &runtime)
            .await
            .context("cleanup lifecycle")?;
        result_deletion::step_up(&fixture, &runtime)
            .await
            .context("cleanup step-up")
    })
    .await
}
