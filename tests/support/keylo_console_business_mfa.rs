//! Synthetic accounts and TOTP codes for business step-up acceptance.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    fixture::{self, MFA_KEY},
    http,
};
use anyhow::{ensure, Context, Result};
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed, verify_totp_code},
};
use serde_json::json;
use sqlx::PgPool;
use totp_rs::{Algorithm, Secret, TOTP};

pub(crate) async fn sign_in(
    f: &BusinessFixture,
    organization: bool,
) -> Result<(http::Browser, String, String)> {
    let username = format!("mfa-{}", uuid::Uuid::new_v4().simple());
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let class = if organization {
        "external_customer"
    } else {
        "internal_employee"
    };
    let user = db::create_user_with_email_verified_as_class(
        &f.org.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        class,
    )
    .await?;
    if organization {
        let principal = fixture::principal(&f.org.admin, &user.id).await?;
        db::upsert_organization_membership(
            &f.org.admin,
            &f.org.organization,
            &principal,
            "active",
            None,
            None,
        )
        .await?;
        db::assign_organization_role(
            &f.org.admin,
            &f.org.organization,
            &principal,
            fixture::ADMIN_ROLE,
            None,
        )
        .await?;
    } else {
        db::assign_role_to_user(&f.org.admin, &user.id, PLATFORM_ADMIN).await?;
    }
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
        verified.body["active_organization_id"].as_str()
            == organization.then_some(f.org.organization.as_str()),
        "incorrect selected organization"
    );
    Ok((http::Browser::from_reply(&verified)?, user.id, seed))
}

pub(crate) async fn next_code(admin: &PgPool, user: &str, seed: &str) -> Result<String> {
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
