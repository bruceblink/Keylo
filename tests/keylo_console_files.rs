//! Organization file requests use the product router and a restricted database role.

#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_business_mfa.rs"]
mod business_mfa;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_file_cases.rs"]
mod file_cases;
#[path = "support/keylo_console_file_delete.rs"]
mod file_delete;
#[path = "support/keylo_console_file_mfa.rs"]
mod file_mfa;
#[path = "support/keylo_console_org_fixture.rs"]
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
async fn files_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare organization file actors")?;
        file_cases::input(&actors).await.context("file input")?;
        file_cases::lifecycle(&actors)
            .await
            .context("file lifecycle")?;
        file_cases::isolation(&actors, &runtime)
            .await
            .context("file isolation")?;
        file_mfa::check(&actors).await.context("file step-up")?;
        file_cases::download_permission(&actors)
            .await
            .context("file download permission")?;
        file_delete::check(&actors, &admin)
            .await
            .context("file deletion")?;
        file_cases::revocation(&actors)
            .await
            .context("file revocation")?;
        Ok(())
    })
    .await
}
