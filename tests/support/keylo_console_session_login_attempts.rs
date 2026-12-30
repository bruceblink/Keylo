//! Verify historical login attempts through the real browser routes and RLS.

use super::{
    browser::Browser,
    expect,
    fixture::{create_mfa_account, principal_id, SessionFixture},
    login::{anonymous, credentials, SESSION},
    secret, verification,
};
use anyhow::{ensure, Context, Result};
use axum::http::{header, Method};
use keylo::{
    db,
    keylo_console::{
        browser::token_digest,
        step_up::{self, StepUpBinding},
    },
};
use serde_json::json;
use uuid::Uuid;

// Do not derive Debug. Failures must never print account or request data.
#[derive(sqlx::FromRow)]
struct Attempt {
    id: String,
    user_id: Option<String>,
    organization_id: Option<String>,
    tenant_id: Option<String>,
    channel: String,
    device: String,
    status: String,
    mfa_failures: i32,
    finished: bool,
    mfa_expiry: bool,
}

async fn attempts(fixture: &SessionFixture) -> Result<Vec<Attempt>> {
    sqlx::query_as(
        "SELECT id::text AS id, user_id, organization_id, tenant_id, channel, device,
                status, mfa_failures, finished_at IS NOT NULL AS finished,
                mfa_expires_at IS NOT NULL AS mfa_expiry
         FROM console_login_attempts ORDER BY started_at, id",
    )
    .fetch_all(&fixture.admin)
    .await
    .map_err(|_| anyhow::anyhow!("could not read login attempts"))
}

fn new_attempt<'a>(before: &[Attempt], after: &'a [Attempt]) -> Result<&'a Attempt> {
    ensure!(
        after.len() == before.len() + 1,
        "expected one new login attempt"
    );
    let mut added = after
        .iter()
        .filter(|row| !before.iter().any(|old| old.id == row.id));
    let row = added.next().context("missing new login attempt")?;
    ensure!(added.next().is_none(), "duplicate login attempts");
    ensure!(row.channel == "web", "unexpected login channel");
    ensure!(
        matches!(
            row.device.as_str(),
            "desktop" | "mobile" | "tablet" | "unknown"
        ),
        "unexpected login device"
    );
    Ok(row)
}

fn check_state(row: &Attempt, status: &str, user: Option<&str>, finished: bool) -> Result<()> {
    ensure!(row.status == status, "unexpected login attempt status");
    ensure!(
        row.user_id.as_deref() == user,
        "unexpected login attempt user"
    );
    ensure!(
        row.finished == finished,
        "unexpected login attempt completion"
    );
    Ok(())
}

fn no_organization(row: &Attempt) -> Result<()> {
    ensure!(
        row.organization_id.is_none() && row.tenant_id.is_none(),
        "unselected login was attributed to an organization"
    );
    Ok(())
}

async fn same_attempts(fixture: &SessionFixture, before: &[Attempt]) -> Result<()> {
    let after = attempts(fixture).await?;
    ensure!(
        after.len() == before.len(),
        "unexpected login attempt count"
    );
    for old in before {
        let row = after
            .iter()
            .find(|row| row.id == old.id)
            .context("login attempt disappeared")?;
        ensure!(
            row.user_id == old.user_id
                && row.organization_id == old.organization_id
                && row.tenant_id == old.tenant_id
                && row.status == old.status
                && row.mfa_failures == old.mfa_failures
                && row.finished == old.finished
                && row.mfa_expiry == old.mfa_expiry,
            "existing login attempt changed"
        );
    }
    Ok(())
}

async fn password_login(
    fixture: &SessionFixture,
    username: &str,
    password: &str,
) -> Result<super::http::Reply> {
    anonymous(fixture)
        .await?
        .write(
            &fixture.router,
            Method::POST,
            SESSION,
            Some(&credentials(username, password)),
        )
        .await
}

async fn check_password_attempts(fixture: &SessionFixture) -> Result<()> {
    let before = attempts(fixture).await?;
    ensure!(before.is_empty(), "unexpected initial login attempts");
    let reply = password_login(fixture, &fixture.username, &fixture.password).await?;
    expect(&reply, 200, None)?;
    let browser = Browser::from_reply(&reply)?;
    let session = browser.get(&fixture.router, SESSION).await?;
    expect(&session, 200, None)?;
    ensure!(
        session.body["active_organization_id"].is_null(),
        "organization was auto-selected"
    );
    let initial = attempts(fixture).await?;
    let row = new_attempt(&before, &initial)?;
    check_state(row, "success", Some(&fixture.user_id), true)?;
    no_organization(row)?;
    let selected = browser
        .write(
            &fixture.router,
            Method::PUT,
            "/api/v1/session/organization",
            Some(&json!({"organization_id": fixture.organization_id})),
        )
        .await?;
    expect(&selected, 200, None)?;
    let selected = Browser::from_reply(&selected)?;
    let switched = selected
        .write(
            &fixture.router,
            Method::PUT,
            "/api/v1/session/organization",
            Some(&json!({"organization_id": fixture.second_organization_id})),
        )
        .await?;
    expect(&switched, 200, None)?;
    same_attempts(fixture, &initial).await?;

    let unknown = format!("unknown-{}", Uuid::new_v4().simple());
    let reply = password_login(fixture, &unknown, &secret()).await?;
    expect(&reply, 401, Some("invalid_credentials"))?;
    let after_unknown = attempts(fixture).await?;
    let row = new_attempt(&initial, &after_unknown)?;
    check_state(row, "failed", None, true)?;
    no_organization(row)?;
    let stored: String = sqlx::query_scalar(
        "SELECT to_jsonb(a)::text FROM console_login_attempts a WHERE id::text = $1",
    )
    .bind(&row.id)
    .fetch_one(&fixture.admin)
    .await
    .map_err(|_| anyhow::anyhow!("could not inspect unknown login attempt"))?;
    ensure!(
        !stored.contains(&unknown) && !stored.contains(&token_digest(&unknown)),
        "unknown login stored a username or its digest"
    );
    Ok(())
}

async fn check_password_lockout(fixture: &SessionFixture) -> Result<()> {
    let wrong = secret();
    for (status, code, outcome, known) in [
        (401, "invalid_credentials", "failed", true),
        (429, "rate_limited", "locked", true),
        (429, "rate_limited", "locked", false),
    ] {
        let before = attempts(fixture).await?;
        let reply = password_login(fixture, &fixture.username, &wrong).await?;
        expect(&reply, status, Some(code))?;
        let after = attempts(fixture).await?;
        let row = new_attempt(&before, &after)?;
        check_state(
            row,
            outcome,
            known.then_some(fixture.user_id.as_str()),
            true,
        )?;
        no_organization(row)?;
    }
    Ok(())
}

async fn check_mfa_attempt(fixture: &SessionFixture) -> Result<Browser> {
    let before = attempts(fixture).await?;
    let (browser, verification_id) = verification::challenge(fixture, &fixture.mfa).await?;
    let pending = attempts(fixture).await?;
    let row = new_attempt(&before, &pending)?;
    check_state(row, "pending", Some(&fixture.mfa.id), false)?;
    no_organization(row)?;
    ensure!(
        row.mfa_failures == 0 && row.mfa_expiry,
        "invalid pending MFA state"
    );
    let attempt_id = row.id.clone();
    let wrong = verification::invalid_code(&fixture.mfa.seed)?;
    let reply = verification::verify(fixture, &browser, &verification_id, &wrong).await?;
    expect(&reply, 401, Some("invalid_credentials"))?;
    let failed_code = attempts(fixture).await?;
    ensure!(
        failed_code.len() == pending.len(),
        "MFA created another attempt"
    );
    let row = failed_code
        .iter()
        .find(|row| row.id == attempt_id)
        .context("MFA attempt disappeared")?;
    check_state(row, "pending", Some(&fixture.mfa.id), false)?;
    no_organization(row)?;
    ensure!(row.mfa_failures == 1, "MFA failure was not recorded");
    let code = verification::next_code(fixture, &fixture.mfa).await?;
    let reply = verification::verify(fixture, &browser, &verification_id, &code).await?;
    expect(&reply, 200, None)?;
    let authenticated = Browser::from_reply(&reply)?;
    let completed = attempts(fixture).await?;
    ensure!(
        completed.len() == pending.len(),
        "MFA success created another attempt"
    );
    let row = completed
        .iter()
        .find(|row| row.id == attempt_id)
        .context("MFA attempt disappeared")?;
    check_state(row, "success", Some(&fixture.mfa.id), true)?;
    ensure!(
        row.organization_id.as_deref() == Some(&fixture.organization_id)
            && row.tenant_id.is_some()
            && row.mfa_failures == 1,
        "MFA success did not retain its organization and failure count"
    );
    let replay = verification::verify(fixture, &browser, &verification_id, &code).await?;
    expect(&replay, 401, Some("unauthenticated"))?;
    same_attempts(fixture, &completed).await?;
    Ok(authenticated)
}

async fn check_step_up(fixture: &SessionFixture, browser: &Browser) -> Result<()> {
    let before = attempts(fixture).await?;
    let binding = StepUpBinding {
        organization_id: fixture.organization_id.clone(),
        operation: "organization.members.roles.write".into(),
        target: Uuid::new_v4().to_string(),
        content_digest: secret(),
        version: "\"version-1\"".into(),
        idempotency_key: Uuid::new_v4().simple().to_string(),
    };
    let id = step_up::issue(&fixture.runtime, &browser.token(&fixture.config)?, &binding)
        .await?
        .context("could not issue step-up verification")?;
    let code = verification::next_code(fixture, &fixture.mfa).await?;
    let reply = browser
        .write(
            &fixture.factor_router,
            Method::POST,
            "/api/v1/session/step-up",
            Some(&json!({"verification_id": id, "code": code})),
        )
        .await?;
    expect(&reply, 200, None)?;
    ensure!(
        reply.body["proof"]
            .as_str()
            .is_some_and(|proof| !proof.is_empty()),
        "missing step-up proof"
    );
    same_attempts(fixture, &before).await
}

async fn tenant_can_read(
    fixture: &SessionFixture,
    user: &str,
    organization: &str,
    attempt: &str,
) -> Result<bool> {
    let principal = principal_id(&fixture.admin, user).await?;
    let mut tx = fixture.runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    db::set_tenant_context_for_organization(&mut tx, &principal, organization).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_login_attempts WHERE id::text = $1")
            .bind(attempt)
            .fetch_one(&mut *tx)
            .await?;
    tx.rollback().await?;
    Ok(count == 1)
}

async fn check_tenant_isolation(fixture: &SessionFixture) -> Result<()> {
    let key = fixture
        .config
        .mfa_secret_key_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test MFA key"))?;
    let foreign =
        create_mfa_account(&fixture.admin, &fixture.foreign_organization_id, &key).await?;
    let browser = verification::sign_in_mfa(fixture, &foreign).await?;
    let session = browser.get(&fixture.router, SESSION).await?;
    expect(&session, 200, None)?;
    ensure!(
        session.body["active_organization_id"] == fixture.foreign_organization_id,
        "foreign organization was not selected"
    );
    let rows = attempts(fixture).await?;
    let own = rows
        .iter()
        .find(|row| row.user_id.as_deref() == Some(&fixture.mfa.id) && row.status == "success")
        .context("missing own organization login")?;
    let other = rows
        .iter()
        .find(|row| row.user_id.as_deref() == Some(&foreign.id) && row.status == "success")
        .context("missing foreign organization login")?;
    ensure!(
        other.organization_id.as_deref() == Some(&fixture.foreign_organization_id)
            && other.tenant_id.is_some()
            && own.tenant_id != other.tenant_id,
        "incorrect tenant attribution"
    );
    ensure!(
        tenant_can_read(fixture, &fixture.mfa.id, &fixture.organization_id, &own.id).await?,
        "own tenant cannot read login"
    );
    ensure!(
        !tenant_can_read(
            fixture,
            &fixture.mfa.id,
            &fixture.organization_id,
            &other.id
        )
        .await?,
        "foreign login visible to own tenant"
    );
    ensure!(
        tenant_can_read(
            fixture,
            &foreign.id,
            &fixture.foreign_organization_id,
            &other.id
        )
        .await?,
        "foreign tenant cannot read its login"
    );
    ensure!(
        !tenant_can_read(
            fixture,
            &foreign.id,
            &fixture.foreign_organization_id,
            &own.id
        )
        .await?,
        "own login visible to foreign tenant"
    );
    Ok(())
}

pub(crate) async fn check_login_attempts(fixture: &SessionFixture) -> Result<()> {
    check_password_attempts(fixture)
        .await
        .context("password login attempts")?;
    check_password_lockout(fixture)
        .await
        .context("password lockout attempts")?;
    let browser = check_mfa_attempt(fixture)
        .await
        .context("MFA login attempts")?;
    check_step_up(fixture, &browser)
        .await
        .context("step-up does not create login attempts")?;
    check_tenant_isolation(fixture)
        .await
        .context("login attempt tenant isolation")
}

async fn verify_with_shared_lock(
    fixture: &SessionFixture,
    browser: &Browser,
    id: &str,
    code: &str,
) -> Result<super::http::Reply> {
    browser
        .write(
            &fixture.router,
            Method::POST,
            "/api/v1/session/verification",
            Some(&json!({"verification_id": id, "code": code})),
        )
        .await
}

pub(crate) async fn check_mfa_lock_recovery(fixture: &SessionFixture) -> Result<()> {
    let (browser, id) = verification::challenge(fixture, &fixture.mfa).await?;
    let pending = attempts(fixture).await?;
    ensure!(pending.len() == 1, "expected one pending MFA attempt");
    let wrong = verification::invalid_code(&fixture.mfa.seed)?;
    for (status, code) in [(401, "invalid_credentials"), (429, "rate_limited")] {
        let reply = verify_with_shared_lock(fixture, &browser, &id, &wrong).await?;
        expect(&reply, status, Some(code))?;
    }
    let locked_account = attempts(fixture).await?;
    ensure!(
        locked_account.len() == 1 && locked_account[0].id == pending[0].id,
        "shared lock changed the attempt identity"
    );
    check_state(&locked_account[0], "pending", Some(&fixture.mfa.id), false)?;
    no_organization(&locked_account[0])?;
    ensure!(
        locked_account[0].mfa_failures == 2,
        "shared lock lost MFA failures"
    );
    let factor_key = format!("console:factor:{}", token_digest(&fixture.mfa.id));
    let expired = sqlx::query(
        "UPDATE security_login_states SET locked_until = created_at + INTERVAL '1 microsecond',
         failure_expires_at = created_at + INTERVAL '1 microsecond'
         WHERE key_namespace = $1 AND key_logical_key = $2 AND locked_until > NOW()",
    )
    .bind(&fixture.config.security_state_namespace)
    .bind(factor_key)
    .execute(&fixture.admin)
    .await
    .map_err(|_| anyhow::anyhow!("could not expire the test factor lock"))?
    .rows_affected();
    ensure!(expired == 1, "test factor lock was not found");
    let code = verification::next_code(fixture, &fixture.mfa).await?;
    let reply = verify_with_shared_lock(fixture, &browser, &id, &code).await?;
    expect(&reply, 200, None)?;
    let completed = attempts(fixture).await?;
    ensure!(
        completed.len() == 1 && completed[0].id == pending[0].id,
        "recovery created another attempt"
    );
    check_state(&completed[0], "success", Some(&fixture.mfa.id), true)?;
    ensure!(
        completed[0].mfa_failures == 2
            && completed[0].organization_id.as_deref() == Some(&fixture.organization_id)
            && completed[0].tenant_id.is_some(),
        "recovery lost the attempt details"
    );
    check_mfa_request_limit(fixture, &completed).await
}

async fn check_mfa_request_limit(fixture: &SessionFixture, before: &[Attempt]) -> Result<()> {
    let (browser, id) = verification::challenge(fixture, &fixture.mfa).await?;
    let wrong = verification::invalid_code(&fixture.mfa.seed)?;
    for number in 1..=5 {
        let reply = verification::verify(fixture, &browser, &id, &wrong).await?;
        if number == 5 {
            expect(&reply, 429, Some("rate_limited"))?;
        } else {
            expect(&reply, 401, Some("invalid_credentials"))?;
        }
    }
    let after = attempts(fixture).await?;
    let row = new_attempt(before, &after)?;
    check_state(row, "locked", Some(&fixture.mfa.id), true)?;
    no_organization(row)?;
    ensure!(row.mfa_failures == 5, "MFA request limit was not recorded");
    let replay = verification::verify(fixture, &browser, &id, &wrong).await?;
    expect(&replay, 401, Some("unauthenticated"))?;
    same_attempts(fixture, &after).await
}

async fn session_count(fixture: &SessionFixture) -> Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM console_browser_sessions")
        .fetch_one(&fixture.admin)
        .await
        .map_err(|_| anyhow::anyhow!("could not count browser sessions"))
}

async fn exercise_storage_failure(fixture: &SessionFixture) -> Result<()> {
    let before = session_count(fixture).await?;
    let reply = password_login(fixture, &fixture.username, &fixture.password).await?;
    expect(&reply, 503, Some("unavailable"))?;
    ensure!(
        !reply.headers.contains_key(header::SET_COOKIE),
        "failed login issued a cookie"
    );
    ensure!(
        session_count(fixture).await? == before,
        "failed login left a live session"
    );
    let unknown = format!("unknown-{}", Uuid::new_v4().simple());
    let denied = password_login(fixture, &unknown, &secret()).await?;
    expect(&denied, 401, Some("invalid_credentials"))?;
    ensure!(
        !denied.headers.contains_key(header::SET_COOKIE),
        "rejected login issued a cookie"
    );
    ensure!(
        attempts(fixture).await?.is_empty(),
        "failed storage persisted an attempt"
    );
    Ok(())
}

pub(crate) async fn check_storage_failure(fixture: &SessionFixture) -> Result<()> {
    sqlx::raw_sql(
        "CREATE FUNCTION test_login_attempt_failure() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'test login attempt storage failure'; END $$;
         CREATE TRIGGER test_login_attempt_failure BEFORE INSERT OR UPDATE ON console_login_attempts
         FOR EACH ROW EXECUTE FUNCTION test_login_attempt_failure();",
    )
    .execute(&fixture.admin)
    .await
    .map_err(|_| anyhow::anyhow!("could not install test storage failure"))?;
    let outcome = exercise_storage_failure(fixture).await;
    sqlx::raw_sql(
        "DROP TRIGGER test_login_attempt_failure ON console_login_attempts;
         DROP FUNCTION test_login_attempt_failure();",
    )
    .execute(&fixture.admin)
    .await
    .map_err(|_| anyhow::anyhow!("could not remove test storage failure"))?;
    outcome.context("login attempt storage failure")
}
