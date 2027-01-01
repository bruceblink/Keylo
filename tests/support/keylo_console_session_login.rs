//! Login, browser protection, lockout and account invalidation checks.

use super::{browser::Browser, expect, fixture::SessionFixture, http, secret};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

pub(crate) const SESSION: &str = "/api/v1/session";

pub(crate) fn credentials(username: &str, password: &str) -> Value {
    json!({ "username": username, "password": password })
}

pub(crate) async fn anonymous(fixture: &SessionFixture) -> Result<Browser> {
    let reply = http::bootstrap(&fixture.router).await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

pub(crate) async fn sign_in(fixture: &SessionFixture, password: &str) -> Result<Browser> {
    let browser = anonymous(fixture).await?;
    let reply = browser
        .write(
            &fixture.router,
            Method::POST,
            SESSION,
            Some(&credentials(&fixture.username, password)),
        )
        .await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

pub(crate) async fn check_login(fixture: &SessionFixture) -> Result<()> {
    expect(
        &http::get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let browser = anonymous(fixture).await?;
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let body = credentials(&fixture.username, &fixture.password);
    let bootstrap = http::bootstrap(&fixture.router).await?;
    let tampered = http::Browser::from_bootstrap(&bootstrap)?.with_tampered_cookie();
    let denied = tampered
        .post(&fixture.router, SESSION, body.clone())
        .await?;
    expect(&denied, 403, Some("permission_denied"))?;
    for (origin, csrf) in [
        (None, Some(browser.csrf.as_str())),
        (
            Some("https://other.example.test"),
            Some(browser.csrf.as_str()),
        ),
        (Some(http::ORIGIN), None),
        (Some(http::ORIGIN), Some("invalid")),
    ] {
        let reply = browser
            .request(
                &fixture.router,
                Method::POST,
                SESSION,
                Some(&body),
                origin,
                csrf,
            )
            .await?;
        expect(&reply, 403, Some("permission_denied"))?;
    }
    let wrong = credentials(&fixture.username, &secret());
    let first = browser
        .write(&fixture.router, Method::POST, SESSION, Some(&wrong))
        .await?;
    expect(&first, 401, Some("invalid_credentials"))?;
    let second = browser
        .write(&fixture.router, Method::POST, SESSION, Some(&wrong))
        .await?;
    expect(&second, 429, Some("rate_limited"))?;
    let locked = browser
        .write(&fixture.router, Method::POST, SESSION, Some(&body))
        .await?;
    expect(&locked, 429, Some("rate_limited"))?;
    // Expire only this test's lock records. No wall-clock sleep is needed.
    sqlx::query(
        "UPDATE security_login_states SET locked_until = created_at + INTERVAL '1 microsecond',
                    failure_expires_at = created_at + INTERVAL '1 microsecond'
                 WHERE key_namespace = $1",
    )
    .bind(&fixture.config.security_state_namespace)
    .execute(&fixture.admin)
    .await?;
    let reply = browser
        .write(&fixture.router, Method::POST, SESSION, Some(&body))
        .await?;
    expect(&reply, 200, None)?;
    let signed_in = Browser::from_reply(&reply)?;
    ensure!(signed_in.csrf != browser.csrf, "login did not rotate CSRF");
    let current = signed_in.get(&fixture.router, SESSION).await?;
    expect(&current, 200, None)?;
    ensure!(
        current.body["user"]["id"] == fixture.user_id,
        "session has the wrong user"
    );
    let bootstrap = signed_in.get(&fixture.router, "/api/v1/bootstrap").await?;
    expect(&bootstrap, 200, None)?;
    ensure!(
        bootstrap.body["csrf_token"] == signed_in.csrf,
        "bootstrap replaced a live session's CSRF"
    );
    let old_csrf = signed_in
        .request(
            &fixture.router,
            Method::DELETE,
            SESSION,
            None,
            Some(http::ORIGIN),
            Some(&browser.csrf),
        )
        .await?;
    expect(&old_csrf, 403, Some("permission_denied"))?;
    let logout = signed_in
        .write(&fixture.router, Method::DELETE, SESSION, None)
        .await?;
    expect(&logout, 204, None)?;
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let replay = signed_in
        .write(&fixture.router, Method::DELETE, SESSION, None)
        .await?;
    expect(&replay, 401, Some("unauthenticated"))?;
    check_single_session_policy(fixture)
        .await
        .context("single session policy")?;
    Ok(())
}

async fn check_single_session_policy(fixture: &SessionFixture) -> Result<()> {
    let mut config = fixture.config.clone();
    config.session_policy = "single_user_session".into();
    let router = super::app(config, &fixture.runtime)?;
    let body = credentials(&fixture.username, &fixture.password);
    let mut issued = Vec::new();
    for _ in 0..2 {
        let bootstrap = http::bootstrap(&router).await?;
        let browser = Browser::from_reply(&bootstrap)?;
        let reply = browser
            .write(&router, Method::POST, SESSION, Some(&body))
            .await?;
        expect(&reply, 200, None)?;
        issued.push(Browser::from_reply(&reply)?);
    }
    expect(
        &issued[0].get(&router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    expect(&issued[1].get(&router, SESSION).await?, 200, None)?;
    let logout = issued[1]
        .write(&router, Method::DELETE, SESSION, None)
        .await?;
    expect(&logout, 204, None)
}

pub(crate) async fn check_account_invalidation(fixture: &SessionFixture) -> Result<()> {
    check_forced_password_change(fixture)
        .await
        .context("forced password change")?;
    check_factor_changes(fixture)
        .await
        .context("factor changes")?;
    let browser = sign_in(fixture, &fixture.password).await?;
    sqlx::query("UPDATE users SET active = FALSE WHERE id = $1")
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await?;
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    sqlx::query("UPDATE users SET active = TRUE WHERE id = $1")
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await?;
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;

    let browser = sign_in(fixture, &fixture.password).await?;
    let replacement = format!("Aa1!{}", secret());
    let hash = bcrypt::hash(&replacement, bcrypt::DEFAULT_COST)
        .map_err(|_| anyhow::anyhow!("could not hash replacement password"))?;
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(hash)
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await
        .map_err(|_| anyhow::anyhow!("could not update test password"))?;
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let browser = sign_in(fixture, &replacement).await?;
    let digest = keylo::keylo_console::browser::token_digest(&browser.token(&fixture.config)?);
    let expired = sqlx::query("UPDATE console_browser_sessions SET expires_at = NOW() - INTERVAL '1 second', idle_expires_at = NOW() - INTERVAL '1 second' WHERE token_hash = $1")
        .bind(digest).execute(&fixture.admin).await?.rows_affected();
    ensure!(expired == 1, "could not expire the current test session");
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let renewed = browser.get(&fixture.router, "/api/v1/bootstrap").await?;
    expect(&renewed, 200, None)?;
    ensure!(
        renewed.body["csrf_token"] != browser.csrf,
        "expired session kept its CSRF token"
    );
    Ok(())
}

async fn check_forced_password_change(fixture: &SessionFixture) -> Result<()> {
    let signed_in = sign_in(fixture, &fixture.password).await?;
    sqlx::query("UPDATE users SET password_change_required = TRUE WHERE id = $1")
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await?;
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let anonymous = anonymous(fixture).await?;
    let denied = anonymous
        .write(
            &fixture.router,
            Method::POST,
            SESSION,
            Some(&credentials(&fixture.username, &fixture.password)),
        )
        .await?;
    expect(&denied, 403, Some("permission_denied"))?;
    sqlx::query("UPDATE users SET password_change_required = FALSE WHERE id = $1")
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await?;
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )
}

async fn check_factor_changes(fixture: &SessionFixture) -> Result<()> {
    let signed_in = sign_in(fixture, &fixture.password).await?;
    let key = fixture
        .config
        .mfa_secret_key_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test MFA key"))?;
    let seed = keylo::models::generate_totp_seed();
    let encrypted = keylo::models::encrypt_totp_seed(&seed, &key)
        .map_err(|_| anyhow::anyhow!("could not encrypt test seed"))?;
    keylo::db::save_pending_totp_credential(&fixture.admin, &fixture.user_id, &encrypted)
        .await
        .map_err(|_| anyhow::anyhow!("could not save test factor"))?;
    ensure!(
        keylo::db::enable_totp_credential(&fixture.admin, &fixture.user_id, 0).await?,
        "could not enable test factor"
    );
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let before_delete = auth_version(fixture).await?;
    sqlx::query("DELETE FROM mfa_totp_credentials WHERE user_id = $1")
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await?;
    ensure!(
        auth_version(fixture).await? == before_delete + 1,
        "removing TOTP did not change the account version"
    );
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;

    let signed_in = sign_in(fixture, &fixture.password).await?;
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO passkey_credentials (id, user_id, credential_id, credential) VALUES ($1, $2, $1, '{}'::jsonb)")
        .bind(id).bind(&fixture.user_id).execute(&fixture.admin).await?;
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;
    let before_delete = auth_version(fixture).await?;
    sqlx::query("DELETE FROM passkey_credentials WHERE user_id = $1")
        .bind(&fixture.user_id)
        .execute(&fixture.admin)
        .await?;
    ensure!(
        auth_version(fixture).await? == before_delete + 1,
        "removing passkey did not change the account version"
    );
    expect(
        &signed_in.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )
}

async fn auth_version(fixture: &SessionFixture) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT browser_auth_version FROM users WHERE id = $1")
            .bind(&fixture.user_id)
            .fetch_one(&fixture.admin)
            .await?,
    )
}
