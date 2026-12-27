//! Workbench reads use the product router and restricted PostgreSQL role.

#[path = "support/keylo_console_workbench_access.rs"]
mod access;
#[path = "support/keylo_console_workbench_activity.rs"]
mod activity;
#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_workbench_content.rs"]
mod content;
#[path = "support/keylo_console_dashboard_health.rs"]
mod dashboard_health;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_dictionary_job_health.rs"]
mod dictionary_job_health;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_export_http.rs"]
mod jobs;
#[path = "support/keylo_console_workbench_http.rs"]
mod requests;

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
async fn workbench_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare business actors")?;
        access::check(&f)
            .await
            .context("workbench access and empty state")?;
        access::rate_limit(&f)
            .await
            .context("workbench rate limit")?;
        access::disabled_modes(&f)
            .await
            .context("workbench module availability")?;
        content::check(&f)
            .await
            .context("workbench content and parameters")?;
        activity::check(&f).await.context("workbench activity")?;
        dictionary_job_health::check(&f, &runtime)
            .await
            .context("dictionary job health")?;
        dashboard_health::check(&f, &runtime)
            .await
            .context("dashboard health")?;
        access::isolation_and_revocation(&f)
            .await
            .context("workbench scope and revocation")?;
        access::dependency_failure(&f)
            .await
            .context("workbench dependency recovery")?;
        Ok(())
    })
    .await
}
