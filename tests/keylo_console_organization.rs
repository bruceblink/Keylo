//! PostgreSQL and HTTP acceptance for organization reads. The ignored test creates
//! an isolated database and restricted runtime role using TEST_DATABASE_URL.

#[path = "support/keylo_console_org_checks.rs"]
mod checks;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_dashboard.rs"]
mod dashboard;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_org_role_details.rs"]
mod role_details;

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
async fn organization_reads_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        checks::check_shapes_and_pagination(&fixture)
            .await
            .context("response shapes and pagination")?;
        // The boundary suite consumes the unselected token when switching organizations.
        dashboard::check(&fixture)
            .await
            .context("dashboard audit metrics")?;
        checks::check_boundaries(&fixture)
            .await
            .context("organization and source boundaries")?;
        checks::check_role_visibility(&fixture)
            .await
            .context("role visibility and complete ETag")?;
        checks::check_permissions(&fixture)
            .await
            .context("current permissions and revocation")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_role_details_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        role_details::check(&fixture)
            .await
            .context("organization role details and direct members")
    })
    .await
}
