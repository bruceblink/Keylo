//! Verify that a TOTP proof binds the canonical recipient and operation ID.

use super::{
    fixture::{self, Fixture, MFA_KEY},
    http::{self, Browser},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed, verify_totp_code},
};
use serde_json::json;
use totp_rs::{Algorithm, Secret, TOTP};

pub(crate) async fn step_up(f: &Fixture) -> Result<()> {
    let seed = generate_totp_seed();
    let encrypted =
        encrypt_totp_seed(&seed, &MFA_KEY).map_err(|_| anyhow::anyhow!("encrypt test seed"))?;
    db::save_pending_totp_credential(&f.admin, &f.user, &encrypted).await?;
    ensure!(
        db::enable_totp_credential(&f.admin, &f.user, 0).await?,
        "enable test TOTP"
    );
    let old = f.browser.get(&f.router, "/api/v1/session").await?;
    http::expect(&old, 401, None)?;
    let browser = login_with_totp(f, &seed).await?;
    let recipient = fixture::recipient();
    let operation = fixture::key();
    let required = browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &f.invite_path(),
            &json!({"recipient":recipient}),
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let verification_id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = next_code(f, &seed).await?;
    let verified = browser
        .post(
            &f.router,
            "/api/v1/session/step-up",
            &json!({
                "verification_id":verification_id, "code":code
            }),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing step-up proof")?;
    for (target, key) in [
        (fixture::recipient(), operation.clone()),
        (recipient.clone(), fixture::key()),
    ] {
        let mismatch = browser
            .write_with_headers(
                &f.router,
                Method::POST,
                &f.invite_path(),
                &json!({"recipient":target}),
                &[("idempotency-key", &key), ("x-step-up-proof", proof)],
            )
            .await?;
        http::expect(&mismatch, 403, Some("permission_denied"))?;
    }
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("x-step-up-proof", proof),
    ];
    let sent = browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &f.invite_path(),
            &json!({"recipient":recipient.to_uppercase()}),
            &headers,
        )
        .await?;
    http::expect(&sent, 201, None)?;
    ensure!(
        sent.body["delivery_status"] == "sent",
        "step-up delivery failed"
    );
    let _credential = f.mail.take_credential(&recipient).await?;
    let replay = browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &f.invite_path(),
            &json!({"recipient":recipient}),
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&replay, 201, None)?;
    ensure!(replay.body == sent.body, "step-up replay changed response");
    f.mail.assert_empty(&recipient).await?;
    let reused = browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &f.invite_path(),
            &json!({"recipient":recipient}),
            &[
                ("idempotency-key", &fixture::key()),
                ("x-step-up-proof", proof),
            ],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))
}

async fn login_with_totp(f: &Fixture, seed: &str) -> Result<Browser> {
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &json!({
                "username":"invite-admin", "password":f.admin_password
            }),
        )
        .await?;
    http::expect(&login, 202, None)?;
    let id = login.body["verification_id"]
        .as_str()
        .context("missing login verification ID")?;
    let code = next_code(f, seed).await?;
    let verified = anonymous
        .post(
            &f.router,
            "/api/v1/session/verification",
            &json!({
                "verification_id":id, "code":code
            }),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    Browser::from_reply(&verified)
}

async fn next_code(f: &Fixture, seed: &str) -> Result<String> {
    let credential = db::get_totp_credential(&f.admin, &f.user)
        .await?
        .context("missing test TOTP")?;
    let secret = Secret::Encoded(seed.into())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        "test".into(),
    )
    .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let now = chrono::Utc::now().timestamp() as u64;
    let current = (now / 30) as i64;
    for step in current.max(credential.last_verified_step.unwrap_or(0) + 1)..=current + 1 {
        let code = totp.generate(step as u64 * 30);
        if verify_totp_code(seed, &code, now).map_err(|_| anyhow::anyhow!("verify test TOTP"))?
            == Some(step)
        {
            return Ok(code);
        }
    }
    anyhow::bail!("no unused test TOTP step is currently valid")
}
