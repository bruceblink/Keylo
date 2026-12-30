//! Product application lifecycle acceptance with a restricted PostgreSQL role.

#[path = "support/keylo_console_application_lifecycle_cases.rs"]
mod cases;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_applications_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_application_lifecycle_mfa.rs"]
mod mfa;
#[path = "support/keylo_console_application_lifecycle_http.rs"]
mod requests;
#[path = "support/keylo_console_application_role_delegation.rs"]
mod role_delegation;
#[path = "support/keylo_console_application_lifecycle_security.rs"]
mod security;
#[path = "support/keylo_console_totp_code.rs"]
mod totp_code;

use anyhow::{Context, Result};
use axum::{middleware, Router};
use keylo::{config::Config, keylo_console, middleware::auth, routes, state::AppState};
use sqlx::PgPool;
use std::sync::Arc;

fn app(mut config: Config, pool: &PgPool) -> Result<Router> {
    // The legacy user token uses the admin-backend audience.
    config.jwt_audiences.push("admin-backend".into());
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    let legacy = routes::application::organization_routes()
        .route_layer(middleware::from_fn(auth::user_authorization_middleware))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ));
    Ok(keylo_console::routes()
        .merge(legacy)
        .merge(routes::auth::public_router())
        .with_state(state))
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_application_lifecycle_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create application lifecycle fixture")?;
        cases::lifecycle(&fixture)
            .await
            .context("application lifecycle")?;
        security::boundaries(&fixture)
            .await
            .context("application access boundaries")?;
        security::rollback(&fixture)
            .await
            .context("application transaction rollback")?;
        mfa::step_up(&fixture)
            .await
            .context("application step-up")?;
        cases::legacy_version(&fixture)
            .await
            .context("legacy update invalidates version")?;
        // The final case switches the administrator's selected organization.
        role_delegation::check(&fixture)
            .await
            .context("application role delegation")
    })
    .await
}
