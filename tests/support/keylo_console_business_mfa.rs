//! Synthetic accounts and TOTP codes for business step-up acceptance.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    fixture::{self, MFA_KEY},
    http,
};
use anyhow::{ensure, Context, Result};
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed},
};
use serde_json::json;
#[path = "keylo_console_totp_code.rs"]
mod totp_code;
pub(crate) use totp_code::next_code;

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
