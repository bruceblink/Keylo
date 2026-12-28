//! Dictionary management and publication use the real router and restricted PostgreSQL role.

#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_business_mfa.rs"]
mod business_mfa;
#[path = "support/keylo_console_dictionary_cases.rs"]
mod cases;
#[path = "support/keylo_console_dictionary_checks.rs"]
mod checks;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_dashboard_insights.rs"]
mod dashboard_insights;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_dictionary_delete.rs"]
mod dictionary_delete;
#[path = "support/real_keylo_console_dictionary_filter_fixture.rs"]
mod dictionary_filter_fixture;
#[path = "support/keylo_console_dictionary_filters.rs"]
mod dictionary_filters;
#[path = "support/keylo_console_dictionary_http.rs"]
mod dictionary_http;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_dictionary_mfa.rs"]
mod mfa;
#[path = "support/keylo_console_platform_dashboard.rs"]
mod platform_dashboard;

use anyhow::{Context, Result};
use axum::Router;
use keylo::{config::Config, keylo_console, state::AppState};
use sqlx::PgPool;
use std::sync::Arc;

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn dictionary_filters_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        dictionary_filter_fixture::seed(&admin, &f.org.organization, &f.org.actor).await?;
        dictionary_filters::check(&f).await
    })
    .await
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn dictionary_deletion_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        dictionary_delete::check(&f, &admin, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn dashboard_insights_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare dashboard insights actors")?;
        dashboard_insights::check(&fixture, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_dashboard_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare dashboard actors")?;
        platform_dashboard::check(&fixture, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn dictionaries_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare business actors")?;
        cases::input_and_access(&f)
            .await
            .context("dictionary input and access")?;
        cases::lifecycle(&f).await.context("dictionary lifecycle")?;
        checks::same_tenant_isolation(&f, &runtime)
            .await
            .context("same tenant isolation")?;
        checks::inherited_permissions(&f)
            .await
            .context("platform role inheritance")?;
        checks::atomicity(&f)
            .await
            .context("dictionary atomicity")?;
        mfa::platform_step_up(&f)
            .await
            .context("platform step-up")?;
        cases::revocation(&f)
            .await
            .context("platform permission revocation")?;
        checks::organization_revocation(&f)
            .await
            .context("organization permission revocation")?;
        Ok(())
    })
    .await
}
