//! Exercise global account changes with real sessions and a restricted PostgreSQL role.

#[path = "support/keylo_console_platform_account_status_access.rs"]
mod access;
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
#[path = "support/keylo_console_platform_account_status_lifecycle.rs"]
mod lifecycle;
#[path = "support/keylo_console_platform_account_status_mfa.rs"]
mod mfa;
#[path = "support/keylo_console_platform_account_status_support.rs"]
mod support;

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
async fn platform_account_status_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("create platform account actors")?;
        access::check(&f)
            .await
            .context("input and permission boundaries")?;
        access::last_admins(&f)
            .await
            .context("last administrator protection")?;
        let replay = lifecycle::check(&f)
            .await
            .context("status lifecycle and concurrency")?;
        lifecycle::activity(&f)
            .await
            .context("platform activity visibility")?;
        mfa::check(&f).await.context("account status step-up")?;
        lifecycle::revocation(&f, &replay)
            .await
            .context("permission revocation")?;
        access::migration(&admin)
            .await
            .context("migration recovery")
    })
    .await
}
