//! Sign in an internal platform administrator with an active customer membership.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    business_mfa, fixture, http,
};
use anyhow::{ensure, Context, Result};
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed},
};
use serde_json::json;

pub(crate) async fn sign_in(f: &BusinessFixture) -> Result<(http::Browser, String, String)> {
    let username = format!("dual-{}", uuid::Uuid::new_v4().simple());
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let user = db::create_user_with_email_verified_as_class(
        &f.org.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "internal_employee",
    )
    .await?;
    let principal = fixture::principal(&f.org.admin, &user.id).await?;
    db::assign_role_to_user(&f.org.admin, &user.id, PLATFORM_ADMIN).await?;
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
    let seed = generate_totp_seed();
    let encrypted = encrypt_totp_seed(&seed, &fixture::MFA_KEY)
        .map_err(|_| anyhow::anyhow!("encrypt test TOTP"))?;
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
    let verification = login.body["verification_id"]
        .as_str()
        .context("missing login verification")?;
    let code = business_mfa::next_code(&f.org.admin, &user.id, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/verification",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    ensure!(
        verified.body["active_organization_id"] == f.org.organization,
        "expected active customer membership"
    );
    Ok((http::Browser::from_reply(&verified)?, user.id, seed))
}
