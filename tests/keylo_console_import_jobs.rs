//! Dictionary imports use real product routes and an isolated PostgreSQL role.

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
#[path = "support/keylo_console_import_http.rs"]
mod imports;
#[path = "support/keylo_console_export_http.rs"]
mod jobs;
#[path = "support/keylo_console_import_lifecycle.rs"]
mod lifecycle;
#[path = "support/keylo_console_import_security.rs"]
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
async fn dictionary_import_round_trip() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare import actors")?;
        lifecycle::round_trip(&actors, &runtime)
            .await
            .context("round-trip import")?;
        lifecycle::empty_dictionary(&actors, &runtime)
            .await
            .context("empty import")?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn dictionary_import_safety_and_recovery() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare import actors")?;
        security::check(&actors, &admin, &runtime)
            .await
            .context("import security")?;
        security::rollback(&actors, &admin, &runtime)
            .await
            .context("import rollback")?;
        Ok(())
    })
    .await
}
