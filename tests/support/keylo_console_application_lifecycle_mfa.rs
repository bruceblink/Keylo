//! Verify TOTP step-up binds an application write and permits its replay.

use super::{
    fixture::{self, OrganizationFixture, MFA_KEY},
    http::{self, Browser},
    requests::{count, create_body, key, path, same_result},
    totp_code::next_code,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed},
};
use serde_json::json;

async fn sign_in(f: &OrganizationFixture) -> Result<(Browser, String, String)> {
    let username = format!("application-mfa-{}", key());
    let password = format!("Aa1!{}", key());
    let user = db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "external_customer",
    )
    .await?;
    let principal = fixture::principal(&f.admin, &user.id).await?;
    db::upsert_organization_membership(&f.admin, &f.organization, &principal, "active", None, None)
        .await?;
    db::assign_organization_role(
        &f.admin,
        &f.organization,
        &principal,
        "keylo-console-org-admin",
        None,
    )
    .await?;
    let seed = generate_totp_seed();
    let encrypted =
        encrypt_totp_seed(&seed, &MFA_KEY).map_err(|_| anyhow::anyhow!("encrypt test TOTP"))?;
    db::save_pending_totp_credential(&f.admin, &user.id, &encrypted).await?;
    ensure!(
        db::enable_totp_credential(&f.admin, &user.id, 0).await?,
        "enable test TOTP"
    );
    let browser = http::bootstrap(&f.router).await?;
    let login = browser
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 202, None)?;
    let verification = login.body["verification_id"]
        .as_str()
        .context("missing login verification")?;
    let code = next_code(&f.admin, &user.id, &seed).await?;
    let verified = browser
        .post(
            &f.router,
            "/api/v1/session/verification",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    ensure!(
        verified.body["active_organization_id"] == f.organization,
        "incorrect selected organization"
    );
    Ok((Browser::from_reply(&verified)?, user.id, seed))
}

pub(crate) async fn step_up(f: &OrganizationFixture) -> Result<()> {
    let (browser, user, seed) = sign_in(f).await?;
    let base = path(&f.organization, None);
    let operation = key();
    let input = create_body("totp-application");
    let headers = [("idempotency-key", operation.as_str())];
    let required = browser
        .write_with_headers(&f.router, Method::POST, &base, &input, &headers)
        .await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(f, false, &operation).await? == 0,
        "verification claimed an operation"
    );
    let verification = required.body["verification_id"]
        .as_str()
        .context("missing step-up verification")?;
    let code = next_code(&f.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing step-up proof")?;
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("x-step-up-proof", proof),
    ];
    http::expect(
        &browser
            .write_with_headers(
                &f.router,
                Method::POST,
                &base,
                &create_body("different-application"),
                &headers,
            )
            .await?,
        403,
        Some("permission_denied"),
    )?;
    let created = browser
        .write_with_headers(&f.router, Method::POST, &base, &input, &headers)
        .await?;
    http::expect(&created, 201, None)?;
    let replay = browser
        .write_with_headers(&f.router, Method::POST, &base, &input, &headers)
        .await?;
    same_result(&created, &replay)?;
    ensure!(
        count(f, false, &operation).await? == 1 && count(f, true, &operation).await? == 1,
        "step-up replay duplicated the operation"
    );
    Ok(())
}
