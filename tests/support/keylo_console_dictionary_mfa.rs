//! A platform administrator without an organization uses a bound one-use proof.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    dictionary_http as d,
    fixture::MFA_KEY,
    http,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed, verify_totp_code},
};
use serde_json::json;
use sqlx::PgPool;
use totp_rs::{Algorithm, Secret, TOTP};

pub(crate) async fn platform_step_up(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = sign_in(f).await?;
    let key = d::key();
    let body = d::body("mfa");
    let path = d::platform();
    let required = d::create(f, &browser, &path, &body, &key).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing step-up proof")?;
    let headers = [
        ("idempotency-key", key.as_str()),
        ("x-step-up-proof", proof),
    ];
    let mut altered = body.clone();
    altered["name"] = json!("Changed");
    let mismatch = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &altered, &headers)
        .await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let success = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &body, &headers)
        .await?;
    http::expect(&success, 201, None)?;
    let replay = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &body, &headers)
        .await?;
    d::expect_replay(&success, &replay)?;
    let reused = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &d::body("mfa_other"),
            &[("idempotency-key", &d::key()), ("x-step-up-proof", proof)],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))?;
    Ok(())
}

async fn sign_in(f: &BusinessFixture) -> Result<(http::Browser, String, String)> {
    let username = format!("mfa-{}", d::key());
    let password = format!("Aa1!{}", d::key());
    let user = db::create_user_with_email_verified_as_class(
        &f.org.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "internal_employee",
    )
    .await?;
    db::assign_role_to_user(&f.org.admin, &user.id, PLATFORM_ADMIN).await?;
    let seed = generate_totp_seed();
    let encrypted =
        encrypt_totp_seed(&seed, &MFA_KEY).map_err(|_| anyhow::anyhow!("encrypt test TOTP"))?;
    db::save_pending_totp_credential(&f.org.admin, &user.id, &encrypted).await?;
    ensure!(
        db::enable_totp_credential(&f.org.admin, &user.id, 0).await?,
        "enable test TOTP"
    );
    let browser = http::bootstrap(&f.org.router).await?;
    let login = browser
        .post(
            &f.org.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 202, None)?;
    let id = login.body["verification_id"]
        .as_str()
        .context("missing login verification ID")?;
    let code = next_code(&f.org.admin, &user.id, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/verification",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    ensure!(
        verified.body["active_organization_id"].is_null(),
        "platform actor selected an organization"
    );
    Ok((http::Browser::from_reply(&verified)?, user.id, seed))
}

async fn next_code(admin: &PgPool, user: &str, seed: &str) -> Result<String> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_verified_step FROM mfa_totp_credentials WHERE user_id = $1",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let secret = Secret::Encoded(seed.to_owned())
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
    for step in current.max(last.unwrap_or(0) + 1)..=current + 1 {
        let code = totp.generate(step as u64 * 30);
        if verify_totp_code(seed, &code, now).map_err(|_| anyhow::anyhow!("verify test TOTP"))?
            == Some(step)
        {
            return Ok(code);
        }
    }
    anyhow::bail!("no unused TOTP step is currently valid")
}
