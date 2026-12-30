//! Organization application directory acceptance with a restricted PostgreSQL role.

#[path = "support/keylo_console_applications_cases.rs"]
mod cases;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_applications_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;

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
async fn organization_applications_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization and authenticated browser")?;
        let applications = cases::seed(&fixture).await.context("seed applications")?;
        cases::directory(&fixture, &applications)
            .await
            .context("directory, pagination and filters")?;
        cases::boundaries(&fixture)
            .await
            .context("session and organization boundaries")?;
        cases::permissions(&fixture)
            .await
            .context("live permission revocation and restoration")
    })
    .await
}
