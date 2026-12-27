//! Role changes, receipts and audit use the real router and restricted SQLx pool.
//! The ignored test creates and removes an isolated database through TEST_DATABASE_URL.

#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_role_creation.rs"]
mod creation;
#[path = "support/keylo_console_role_creation_access.rs"]
mod creation_access;
#[path = "support/keylo_console_role_creation_mfa.rs"]
mod creation_mfa;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_department_access.rs"]
mod department_access;
#[path = "support/keylo_console_department_lifecycle.rs"]
mod department_lifecycle;
#[path = "support/keylo_console_department_security.rs"]
mod department_security;
#[path = "support/keylo_console_department_http.rs"]
mod departments;
#[path = "support/keylo_console_role_edit_access.rs"]
mod edit_access;
#[path = "support/keylo_console_role_edit_mfa.rs"]
mod edit_mfa;
#[path = "support/keylo_console_changes_eligibility.rs"]
mod eligibility;
#[path = "support/keylo_console_changes_events.rs"]
mod events;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_changes_mfa.rs"]
mod mfa;
#[path = "support/keylo_console_changes_owned.rs"]
mod owned;
#[path = "support/keylo_console_profile.rs"]
mod profile;
#[path = "support/keylo_console_profile_modes.rs"]
mod profile_modes;
#[path = "support/keylo_console_profile_security.rs"]
mod profile_security;
#[path = "support/keylo_console_role_edit.rs"]
mod role_edit;
#[path = "support/keylo_console_role_status.rs"]
mod role_status;
#[path = "support/keylo_console_changes_roles.rs"]
mod roles;
#[path = "support/keylo_console_changes_support.rs"]
mod support;
#[path = "support/keylo_console_workspace_tabs.rs"]
mod workspace_tabs;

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
async fn organization_changes_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        roles::check_input_and_boundaries(&fixture)
            .await
            .context("input and boundaries")?;
        roles::check_last_admin(&fixture)
            .await
            .context("last administrator")?;
        eligibility::check_login_eligibility(&fixture, &runtime)
            .await
            .context("last administrator login eligibility")?;
        warm_connections(&runtime).await?;
        let (operation, original_version) = roles::check_replay_and_atomicity(&fixture)
            .await
            .context("role change and replay")?;
        warm_connections(&runtime).await?;
        roles::check_concurrent_admin_removal(&fixture)
            .await
            .context("concurrent administrator removal")?;
        roles::check_self_demotion(&fixture)
            .await
            .context("self-demotion response permissions")?;
        events::check_receipts_and_audit(&fixture, &operation)
            .await
            .context("receipts and audit")?;
        events::check_expiry(&fixture, &operation, &original_version)
            .await
            .context("operation expiry")?;
        mfa::check_step_up(&fixture, &runtime)
            .await
            .context("role change step-up")?;
        events::check_revocation(&fixture, &operation)
            .await
            .context("permission revocation")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_owned_role_assignments_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        owned::check(&fixture)
            .await
            .context("organization-owned role assignment boundaries")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_role_creation_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        creation::check(&fixture)
            .await
            .context("organization role creation")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_role_edit_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        role_edit::check(&fixture)
            .await
            .context("organization role editing")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_role_status_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime)
            .await
            .context("create organization fixture")?;
        role_status::check(&fixture)
            .await
            .context("organization role status")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_department_lifecycle_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        department_lifecycle::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_department_access_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        department_access::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_department_security_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        department_security::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn personal_profile_lifecycle_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        profile::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn personal_profile_security_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        profile_security::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn personal_profile_modes_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        profile_modes::check(&fixture, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn personal_workspace_tabs_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::OrganizationFixture::create(&admin, &runtime).await?;
        workspace_tabs::check(&fixture).await
    })
    .await
}

// Reserve both existing connections before concurrent requests start.
async fn warm_connections(pool: &PgPool) -> Result<()> {
    let first = pool.acquire().await?;
    let second = pool.acquire().await?;
    drop((first, second));
    Ok(())
}
