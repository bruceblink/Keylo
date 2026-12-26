//! Check that last-admin protection follows the actual browser login policy.

use super::{
    app, config,
    fixture::{OrganizationFixture, ADMIN_ROLE, MFA_KEY},
    http::{self, Browser},
    support::{execute_global, key},
};
use anyhow::{ensure, Context, Result};
use axum::{http::Method, Router};
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed},
};
use serde_json::json;
use sqlx::PgPool;

struct Account {
    user: String,
    principal: String,
    username: String,
    password: String,
}

async fn account(f: &OrganizationFixture, internal: bool) -> Result<Account> {
    let username = format!("eligibility-{}", key());
    let password = format!("Aa1!{}", key());
    let user = db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        if internal {
            "internal_employee"
        } else {
            "external_customer"
        },
    )
    .await?;
    let principal = super::fixture::principal(&f.admin, &user.id).await?;
    db::upsert_organization_membership(&f.admin, &f.organization, &principal, "active", None, None)
        .await?;
    db::assign_organization_role(&f.admin, &f.organization, &principal, ADMIN_ROLE, None).await?;
    Ok(Account {
        user: user.id,
        principal,
        username,
        password,
    })
}

async fn login(router: &Router, account: &Account, status: u16) -> Result<http::Reply> {
    let browser = http::bootstrap(router).await?;
    let reply = browser
        .post(
            router,
            "/api/v1/session",
            &json!({
                "username": account.username, "password": account.password
            }),
        )
        .await?;
    http::expect(
        &reply,
        status,
        if status == 503 {
            Some("unavailable")
        } else {
            None
        },
    )?;
    Ok(reply)
}

async fn admin_binding(f: &OrganizationFixture, principal: &str, add: bool) -> Result<()> {
    let sql = if add {
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3"
    };
    execute_global(&f.admin, sql, &[&f.organization, principal, ADMIN_ROLE]).await?;
    Ok(())
}

async fn remove_self(
    f: &OrganizationFixture,
    router: &Router,
    browser: &Browser,
    principal: &str,
) -> Result<http::Reply> {
    let path = format!(
        "/api/v1/organizations/{}/members/{principal}/roles",
        f.organization
    );
    let read = browser.get(router, &path).await?;
    http::expect(&read, 200, None)?;
    let version = read
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    browser
        .write_with_headers(
            router,
            Method::PUT,
            &path,
            &json!({"role_ids":[]}),
            &[("if-match", version), ("idempotency-key", &key())],
        )
        .await
}

pub(crate) async fn check_login_eligibility(
    f: &OrganizationFixture,
    runtime: &PgPool,
) -> Result<()> {
    let mut config = config::configuration(&key(), http::ORIGIN)?;
    config.mfa_require_for_admins = true;
    config.auth_rate_limit_max_requests = 1000;
    config.auth_global_rate_limit_max_requests = 5000;
    let router = app(config, runtime)?;
    let operator = account(f, false).await?;
    let browser = Browser::from_reply(&login(&router, &operator, 200).await?)?;
    let passkey = account(f, false).await?;
    let totp = account(f, false).await?;
    let platform = account(f, true).await?;
    execute_global(&f.admin,
        "INSERT INTO passkey_credentials (id, user_id, credential_id, credential) VALUES ($1, $2, $1, '{}'::jsonb)",
        &[&key(), &passkey.user]).await?;
    let seed = generate_totp_seed();
    let encrypted =
        encrypt_totp_seed(&seed, &MFA_KEY).map_err(|_| anyhow::anyhow!("encrypt test TOTP"))?;
    db::save_pending_totp_credential(&f.admin, &totp.user, &encrypted).await?;
    ensure!(
        db::enable_totp_credential(&f.admin, &totp.user, 0).await?,
        "enable test TOTP"
    );
    let platform_role = match db::get_role_by_name(&f.admin, "super_admin").await? {
        Some(role) => role,
        None => db::create_role_with_options(&f.admin, "super_admin", None, "user", false).await?,
    };
    db::assign_role_to_user(&f.admin, &platform.user, &platform_role.id).await?;
    login(&router, &passkey, 503)
        .await
        .context("passkey-only login")?;
    login(&router, &totp, 503)
        .await
        .context("TOTP without key")?;
    login(&router, &platform, 503)
        .await
        .context("required administrator MFA")?;
    admin_binding(f, &f.actor, false).await?;
    let denied = remove_self(f, &router, &browser, &operator.principal).await?;
    http::expect(&denied, 409, Some("last_admin"))?;
    let backup = account(f, false).await?;
    login(&router, &backup, 200)
        .await
        .context("valid backup login")?;
    let allowed = remove_self(f, &router, &browser, &operator.principal).await?;
    http::expect(&allowed, 200, None)?;
    admin_binding(f, &f.actor, true).await?;
    for principal in [
        &passkey.principal,
        &totp.principal,
        &platform.principal,
        &backup.principal,
    ] {
        admin_binding(f, principal, false).await?;
    }
    Ok(())
}
