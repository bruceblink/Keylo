//! Exercise login verification with real, randomly seeded TOTP credentials.

use super::{
    browser::Browser,
    expect,
    fixture::{MfaAccount, SessionFixture},
    login::{anonymous, credentials, SESSION},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::keylo_console::browser::token_digest;
use serde_json::json;
use totp_rs::{Algorithm, Secret, TOTP};

const VERIFY: &str = "/api/v1/session/verification";

pub(crate) async fn challenge(
    fixture: &SessionFixture,
    account: &MfaAccount,
) -> Result<(Browser, String)> {
    let browser = anonymous(fixture).await?;
    let reply = browser
        .write(
            &fixture.factor_router,
            Method::POST,
            SESSION,
            Some(&credentials(&account.username, &account.password)),
        )
        .await?;
    expect(&reply, 202, None)?;
    ensure!(reply.body["method"] == "totp", "login did not request TOTP");
    let id = reply.body["verification_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .context("login did not return a verification ID")?
        .to_owned();
    Ok((browser, id))
}

pub(crate) async fn verify(
    fixture: &SessionFixture,
    browser: &Browser,
    id: &str,
    code: &str,
) -> Result<super::http::Reply> {
    browser
        .write(
            &fixture.factor_router,
            Method::POST,
            VERIFY,
            Some(&json!({ "verification_id": id, "code": code })),
        )
        .await
}

fn totp(seed: &str) -> Result<TOTP> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test TOTP seed"))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        "verification".into(),
    )
    .map_err(|_| anyhow::anyhow!("could not construct test TOTP"))
}

pub(crate) fn invalid_code(seed: &str) -> Result<String> {
    let totp = totp(seed)?;
    let current = chrono::Utc::now().timestamp() as u64 / 30;
    let valid: Vec<String> = (current.saturating_sub(3)..=current + 3)
        .map(|step| totp.generate(step * 30))
        .collect();
    (0..100)
        .map(|number| format!("{number:06}"))
        .find(|code| !valid.contains(code))
        .context("could not choose an invalid TOTP code")
}

/// Choose a valid step newer than the last accepted step, without sleeping.
pub(crate) async fn next_code(fixture: &SessionFixture, account: &MfaAccount) -> Result<String> {
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_verified_step FROM mfa_totp_credentials WHERE user_id = $1",
    )
    .bind(&account.id)
    .fetch_one(&fixture.admin)
    .await?;
    let current = chrono::Utc::now().timestamp() / 30;
    let totp = totp(&account.seed)?;
    let now = chrono::Utc::now().timestamp() as u64;
    for step in current.max(last.unwrap_or(0) + 1)..=current + 1 {
        let code = totp.generate(step as u64 * 30);
        let verified = keylo::models::verify_totp_code(&account.seed, &code, now)
            .map_err(|_| anyhow::anyhow!("could not verify test TOTP"))?;
        if verified == Some(step) {
            return Ok(code);
        }
    }
    anyhow::bail!("no unused TOTP step is currently valid")
}

pub(crate) async fn sign_in_mfa(fixture: &SessionFixture, account: &MfaAccount) -> Result<Browser> {
    let (browser, id) = challenge(fixture, account).await?;
    let code = next_code(fixture, account).await?;
    let reply = verify(fixture, &browser, &id, &code).await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

pub(crate) async fn check_verification(fixture: &SessionFixture) -> Result<Browser> {
    let account = &fixture.mfa;
    let (browser, id) = challenge(fixture, account)
        .await
        .context("request login verification")?;
    let other = anonymous(fixture).await?;
    let code = next_code(fixture, account).await?;
    expect(
        &verify(fixture, &other, &id, &code).await?,
        401,
        Some("unauthenticated"),
    )
    .context("reject verification from another browser")?;
    expect(
        &browser.get(&fixture.router, SESSION).await?,
        401,
        Some("unauthenticated"),
    )?;

    let wrong = invalid_code(&account.seed)?;
    exhaust_request(fixture, &browser, &id, &wrong)
        .await
        .context("exhaust first verification request")?;
    expect(
        &verify(fixture, &browser, &id, &code).await?,
        401,
        Some("unauthenticated"),
    )
    .context("reject exhausted verification")?;

    let (second_browser, second_id) = challenge(fixture, account).await?;
    exhaust_request(fixture, &second_browser, &second_id, &wrong)
        .await
        .context("exhaust second verification request")?;
    let (locked_browser, locked_id) = challenge(fixture, account).await?;
    let locked = verify(fixture, &locked_browser, &locked_id, &code).await?;
    expect(&locked, 429, Some("rate_limited")).context("lock factor across requests")?;
    ensure!(
        locked.headers.contains_key("retry-after"),
        "factor lock lacks Retry-After"
    );
    let factor_key = format!("console:factor:{}", token_digest(&account.id));
    let expired = sqlx::query(
        "UPDATE security_login_states SET locked_until = created_at + INTERVAL '1 microsecond',
         failure_expires_at = created_at + INTERVAL '1 microsecond'
         WHERE key_namespace = $1 AND key_logical_key = $2 AND locked_until > NOW()",
    )
    .bind(&fixture.config.security_state_namespace)
    .bind(factor_key)
    .execute(&fixture.admin)
    .await?
    .rows_affected();
    ensure!(expired == 1, "could not expire the factor account lock");

    let (expired_browser, expired_id) = challenge(fixture, account).await?;
    let changed = sqlx::query("UPDATE console_browser_verifications SET expires_at = NOW() - INTERVAL '1 second' WHERE id_hash = $1")
        .bind(token_digest(&expired_id)).execute(&fixture.admin).await?.rows_affected();
    ensure!(changed == 1, "could not expire the verification request");
    expect(
        &verify(fixture, &expired_browser, &expired_id, &code).await?,
        401,
        Some("unauthenticated"),
    )
    .context("reject expired verification")?;

    let (browser, id) = challenge(fixture, account).await?;
    let code = next_code(fixture, account).await?;
    let success = verify(fixture, &browser, &id, &code).await?;
    expect(&success, 200, None).context("complete login verification")?;
    let authenticated = Browser::from_reply(&success)?;
    let session = authenticated.get(&fixture.router, SESSION).await?;
    expect(&session, 200, None)?;
    ensure!(
        session.body["user"]["id"] == account.id,
        "verification logged in the wrong user"
    );
    expect(
        &verify(fixture, &browser, &id, &code).await?,
        401,
        Some("unauthenticated"),
    )
    .context("reject verification replay")?;
    let (replay_browser, replay_id) = challenge(fixture, account).await?;
    expect(
        &verify(fixture, &replay_browser, &replay_id, &code).await?,
        401,
        Some("invalid_credentials"),
    )
    .context("reject reused TOTP step")?;
    Ok(authenticated)
}

async fn exhaust_request(
    fixture: &SessionFixture,
    browser: &Browser,
    id: &str,
    wrong: &str,
) -> Result<()> {
    for attempt in 1..=5 {
        let reply = verify(fixture, browser, id, wrong).await?;
        if attempt == 5 {
            expect(&reply, 429, Some("rate_limited"))?;
        } else {
            expect(&reply, 401, Some("invalid_credentials"))?;
        }
    }
    Ok(())
}
