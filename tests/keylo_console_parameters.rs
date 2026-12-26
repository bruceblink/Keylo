//! Parameter management uses the real product router and restricted PostgreSQL role.

#[path = "support/keylo_console_parameter_access.rs"]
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
#[path = "support/keylo_console_parameter_lifecycle.rs"]
mod lifecycle;
#[path = "support/keylo_console_parameter_mfa.rs"]
mod mfa;
#[path = "support/keylo_console_parameter_http.rs"]
mod parameters;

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
async fn parameters_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("prepare business actors")?;
        access::check(&f, &runtime)
            .await
            .context("parameter access and input")?;
        lifecycle::check(&f).await.context("parameter lifecycle")?;
        access::isolation(&f, &runtime)
            .await
            .context("parameter row isolation")?;
        lifecycle::atomicity(&f)
            .await
            .context("parameter atomicity")?;
        mfa::check(&f).await.context("parameter step-up")?;
        access::revocation(&f)
            .await
            .context("parameter permission revocation")?;
        Ok(())
    })
    .await
}
