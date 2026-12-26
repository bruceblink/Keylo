//! Exercise the formal step-up service and its one-use proof through the API.

use super::{
    browser::Browser,
    expect,
    fixture::{add_same_tenant_organization, create_mfa_account, MfaAccount, SessionFixture},
    login::SESSION,
    secret, verification,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::keylo_console::step_up::{self, StepUpBinding};
use serde_json::json;
use uuid::Uuid;

const STEP_UP: &str = "/api/v1/session/step-up";

fn binding(organization: &str) -> StepUpBinding {
    StepUpBinding {
        organization_id: organization.into(),
        operation: "organization.members.roles.write".into(),
        target: Uuid::new_v4().to_string(),
        content_digest: secret(),
        version: "\"version-1\"".into(),
        idempotency_key: Uuid::new_v4().simple().to_string(),
    }
}

fn copy_binding(binding: &StepUpBinding) -> StepUpBinding {
    StepUpBinding {
        organization_id: binding.organization_id.clone(),
        operation: binding.operation.clone(),
        target: binding.target.clone(),
        content_digest: binding.content_digest.clone(),
        version: binding.version.clone(),
        idempotency_key: binding.idempotency_key.clone(),
    }
}

async fn issue(
    fixture: &SessionFixture,
    browser: &Browser,
    binding: &StepUpBinding,
) -> Result<String> {
    step_up::issue(&fixture.runtime, &browser.token(&fixture.config)?, binding)
        .await?
        .context("could not issue a bound verification request")
}

async fn verify(
    fixture: &SessionFixture,
    browser: &Browser,
    id: &str,
    code: &str,
) -> Result<super::http::Reply> {
    browser
        .write(
            &fixture.factor_router,
            Method::POST,
            STEP_UP,
            Some(&json!({"verification_id": id, "code": code})),
        )
        .await
}

async fn proof(
    fixture: &SessionFixture,
    browser: &Browser,
    account: &MfaAccount,
    binding: &StepUpBinding,
) -> Result<String> {
    let id = issue(fixture, browser, binding).await?;
    let code = verification::next_code(fixture, account).await?;
    let reply = verify(fixture, browser, &id, &code).await?;
    expect(&reply, 200, None)?;
    ensure!(
        reply.body["expires_in"]
            .as_u64()
            .is_some_and(|value| value > 0),
        "proof lacks expiry"
    );
    reply.body["proof"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .context("step-up did not return a proof")
}

pub(crate) async fn check_step_up(fixture: &SessionFixture, browser: &Browser) -> Result<()> {
    let binding = binding(&fixture.organization_id);
    ensure!(
        step_up::issue(&fixture.runtime, &secret(), &binding)
            .await?
            .is_none(),
        "unknown session issued verification"
    );
    let expired_id = issue(fixture, browser, &binding).await?;
    let changed = sqlx::query("UPDATE console_browser_verifications SET expires_at = NOW() - INTERVAL '1 second' WHERE id_hash = $1")
        .bind(keylo::keylo_console::browser::token_digest(&expired_id))
        .execute(&fixture.admin).await?.rows_affected();
    ensure!(changed == 1, "could not expire step-up verification");
    let code = verification::next_code(fixture, &fixture.mfa).await?;
    expect(
        &verify(fixture, browser, &expired_id, &code).await?,
        401,
        Some("unauthenticated"),
    )?;

    let exhausted_id = issue(fixture, browser, &binding).await?;
    let wrong = verification::invalid_code(&fixture.mfa.seed)?;
    for attempt in 1..=5 {
        let denied = verify(fixture, browser, &exhausted_id, &wrong).await?;
        if attempt == 5 {
            expect(&denied, 429, Some("rate_limited"))?;
        } else {
            expect(&denied, 401, Some("invalid_credentials"))?;
        }
    }
    expect(
        &verify(fixture, browser, &exhausted_id, &code).await?,
        401,
        Some("unauthenticated"),
    )?;
    let id = issue(fixture, browser, &binding).await?;
    let code = verification::next_code(fixture, &fixture.mfa).await?;
    let body = json!({"verification_id": id, "code": code});
    let denied = browser
        .request(
            &fixture.factor_router,
            Method::POST,
            STEP_UP,
            Some(&body),
            Some("https://other.example.test"),
            Some(&browser.csrf),
        )
        .await?;
    expect(&denied, 403, Some("permission_denied"))?;
    let reply = verify(fixture, browser, &id, &code).await?;
    expect(&reply, 200, None)?;
    let proof = reply.body["proof"]
        .as_str()
        .filter(|value| !value.is_empty())
        .context("missing proof")?;
    let token = browser.token(&fixture.config)?;
    expect(
        &verify(fixture, browser, &id, &code).await?,
        401,
        Some("unauthenticated"),
    )?;
    check_binding(fixture, &token, &binding, proof)
        .await
        .context("proof binding")?;
    let same_tenant = add_same_tenant_organization(fixture, &fixture.mfa.id).await?;
    let mut changed = copy_binding(&binding);
    changed.organization_id = same_tenant;
    ensure!(
        !step_up::consume(&fixture.runtime, &token, &changed, proof).await?,
        "proof accepted another organization in the same tenant"
    );
    changed.organization_id = fixture.second_organization_id.clone();
    ensure!(
        !step_up::consume(&fixture.runtime, &token, &changed, proof).await?,
        "proof accepted another tenant"
    );
    let mut transaction = fixture.runtime.begin().await?;
    let principal = super::fixture::principal_id(&fixture.admin, &fixture.mfa.id).await?;
    keylo::db::set_global_scope(&mut transaction).await?;
    keylo::db::set_tenant_context_for_organization(
        &mut transaction,
        &principal,
        &fixture.organization_id,
    )
    .await?;
    ensure!(
        step_up::consume_in_transaction(&mut transaction, &token, &binding, proof).await?,
        "transaction did not consume valid proof"
    );
    transaction.rollback().await?;
    ensure!(
        step_up::consume(&fixture.runtime, &token, &binding, proof).await?,
        "valid proof was not consumed"
    );
    ensure!(
        !step_up::consume(&fixture.runtime, &token, &binding, proof).await?,
        "proof was consumed twice"
    );
    check_logout_revokes(fixture)
        .await
        .context("logout revokes proof")
}

async fn check_binding(
    fixture: &SessionFixture,
    token: &str,
    binding: &StepUpBinding,
    proof: &str,
) -> Result<()> {
    for field in 0..5 {
        let mut changed = copy_binding(binding);
        match field {
            0 => changed.operation.push('x'),
            1 => changed.target.push('x'),
            2 => changed.content_digest = secret(),
            3 => changed.version.push('x'),
            _ => changed.idempotency_key.push('x'),
        }
        ensure!(
            !step_up::consume(&fixture.runtime, token, &changed, proof).await?,
            "proof accepted a changed binding"
        );
    }
    ensure!(
        !step_up::consume(&fixture.runtime, &secret(), binding, proof).await?,
        "proof accepted another session"
    );
    Ok(())
}

async fn check_logout_revokes(fixture: &SessionFixture) -> Result<()> {
    let key = fixture
        .config
        .mfa_secret_key_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test MFA key"))?;
    let account = create_mfa_account(&fixture.admin, &fixture.organization_id, &key).await?;
    let browser = verification::sign_in_mfa(fixture, &account).await?;
    let binding = binding(&fixture.organization_id);
    let proof = proof(fixture, &browser, &account, &binding).await?;
    let token = browser.token(&fixture.config)?;
    let logout = browser
        .write(&fixture.router, Method::DELETE, SESSION, None)
        .await?;
    expect(&logout, 204, None)?;
    ensure!(
        !step_up::consume(&fixture.runtime, &token, &binding, &proof).await?,
        "logged out session consumed a proof"
    );
    Ok(())
}
