//! Organization approval acceptance uses the product router and restricted PostgreSQL role.

#[path = "support/keylo_console_announcement_http.rs"]
mod announcements;
#[path = "support/keylo_console_approval_http.rs"]
mod approvals;
#[path = "support/keylo_console_approval_archival.rs"]
mod archival;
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
#[path = "support/keylo_console_inbox_acceptance.rs"]
mod inbox_acceptance;
#[path = "support/keylo_console_inbox_approval.rs"]
mod inbox_approval;
#[path = "support/keylo_console_inbox_failure.rs"]
mod inbox_failure;
#[path = "support/keylo_console_approval_lifecycle.rs"]
mod lifecycle;
#[path = "support/keylo_console_approval_recovery.rs"]
mod recovery;
#[path = "support/keylo_console_approval_security.rs"]
mod security;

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
async fn organization_announcement_archive_approval_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime).await?;
        let reviewer = approvals::reviewer(&actors).await?;
        archival::check(&actors, &reviewer).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_approvals_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime).await?;
        let reviewer = approvals::reviewer(&actors).await?;
        lifecycle::check(&actors, &reviewer, &runtime).await?;
        security::check(&actors, &reviewer, &runtime).await?;
        recovery::check(&actors, &reviewer, &admin, &runtime).await?;
        security::step_up(&actors).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn inbox_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let actors = business::BusinessFixture::create(&admin, &runtime).await?;
        inbox_acceptance::check(&actors, &runtime).await
    })
    .await
}
