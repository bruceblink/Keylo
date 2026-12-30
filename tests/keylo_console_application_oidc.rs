//! Product application OIDC management against an isolated PostgreSQL database.

#[path = "support/keylo_console_application_oidc_cases.rs"]
mod cases;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_applications_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;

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
async fn application_oidc_management_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        cases::permissions(&fixture).await?;
        cases::lifecycle(&fixture).await?;
        cases::public_and_duplicate(&fixture).await?;
        cases::rollback(&fixture).await
    })
    .await
}
