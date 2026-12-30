//! PostgreSQL acceptance for browser sessions. Run only against the dedicated
//! test server with TEST_DATABASE_URL and --ignored.

#[path = "support/keylo_console_session_http.rs"]
mod browser;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_session_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_http.rs"]
mod http;
#[path = "support/keylo_console_session_login.rs"]
mod login;
#[path = "support/keylo_console_session_login_attempts.rs"]
mod login_attempts;
#[path = "support/keylo_console_login_statistics.rs"]
mod login_statistics;
#[path = "support/keylo_console_login_statistics_budget.rs"]
mod login_statistics_budget;
#[path = "support/keylo_console_session_oidc_mfa.rs"]
mod oidc_mfa;
#[path = "support/keylo_console_session_organization.rs"]
mod organization;
#[path = "support/keylo_console_session_step_up.rs"]
mod step_up;
#[path = "support/keylo_console_session_verification.rs"]
mod verification;

use aes_gcm::aead::{rand_core::RngCore, OsRng};
use anyhow::{ensure, Context, Result};
use axum::Router;
use http::Reply;
use keylo::{config::Config, keylo_console, state::AppState};
use sqlx::PgPool;
use std::sync::Arc;

fn secret() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

// Error diagnostics include only known codes, never response bodies.
fn expect(reply: &Reply, status: u16, code: Option<&str>) -> Result<()> {
    let actual_code = reply.body["code"]
        .as_str()
        .filter(|code| {
            matches!(
                *code,
                "invalid_credentials"
                    | "unauthenticated"
                    | "permission_denied"
                    | "validation_failed"
                    | "rate_limited"
                    | "unavailable"
                    | "already_installed"
            )
        })
        .unwrap_or("unrecognized");
    ensure!(
        reply.status.as_u16() == status && code.is_none_or(|code| code == actual_code),
        "expected HTTP {status}, received HTTP {} / {actual_code}",
        reply.status.as_u16()
    );
    if code.is_some() {
        ensure!(
            reply.body["message"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
                && reply.body["request_id"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
            "invalid error response"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_session_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime)
            .await
            .context("create session fixture")?;
        login::check_login(&fixture)
            .await
            .context("login and logout")?;
        organization::check_organizations(&fixture)
            .await
            .context("organization selection")?;
        let mfa_session = verification::check_verification(&fixture)
            .await
            .context("TOTP login verification")?;
        step_up::check_step_up(&fixture, &mfa_session)
            .await
            .context("step-up verification")?;
        login::check_account_invalidation(&fixture)
            .await
            .context("account invalidation")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn oidc_browser_mfa_policy_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        oidc_mfa::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_login_attempt_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime)
            .await
            .context("create session fixture")?;
        login_attempts::check_login_attempts(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_login_attempt_lock_recovery() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime)
            .await
            .context("create session fixture")?;
        login_attempts::check_mfa_lock_recovery(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_login_attempt_storage_failure() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime)
            .await
            .context("create session fixture")?;
        login_attempts::check_storage_failure(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_login_statistics_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime)
            .await
            .context("create session fixture")?;
        login_statistics::check(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_login_statistics_query_budget() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        login_statistics_budget::check(&fixture).await
    })
    .await
}
