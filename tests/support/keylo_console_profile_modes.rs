//! Session-only mode can use personal receipts while business receipts stay hidden.

use super::{
    app, config,
    fixture::{self, OrganizationFixture, ADMIN_ROLE},
    http,
    profile::{receipt, tag, PATH},
    support::key,
};
use anyhow::{ensure, Context, Result};
use axum::{http::Method, Router};
use keylo::{config::KeyloMode, db};
use serde_json::json;
use sqlx::PgPool;

async fn routers(runtime: &PgPool) -> Result<(Router, Router)> {
    let admin = config::configuration("unused-test-credential", http::ORIGIN)?;
    let mut iam = admin.clone();
    iam.mode = KeyloMode::StandaloneIam;
    Ok((app(admin, runtime)?, app(iam, runtime)?))
}

async fn actor(f: &OrganizationFixture, router: &Router) -> Result<http::Browser> {
    let username = format!("mode-{}", key());
    let password = format!("Aa1!{}", key());
    let user = db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        true,
        "internal_employee",
    )
    .await?;
    let principal = fixture::principal(&f.admin, &user.id).await?;
    db::upsert_organization_membership(&f.admin, &f.organization, &principal, "active", None, None)
        .await?;
    db::assign_organization_role(&f.admin, &f.organization, &principal, ADMIN_ROLE, None).await?;
    db::assign_role_to_user(&f.admin, &user.id, "keylo-console-platform-admin").await?;
    let anonymous = http::bootstrap(router).await?;
    let login = anonymous
        .post(
            router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    http::Browser::from_reply(&login)
}

pub(crate) async fn check(f: &OrganizationFixture, runtime: &PgPool) -> Result<()> {
    let (admin, iam) = routers(runtime).await?;
    let browser = actor(f, &admin).await?;
    let department = format!("/api/v1/organizations/{}/departments", f.organization);
    let org_operation = key();
    let org = browser
        .write_with_headers(
            &admin,
            Method::POST,
            &department,
            &json!({"code":"MODE","name":"模式部门","parent_id":null,"sort_order":0}),
            &[("idempotency-key", &org_operation)],
        )
        .await?;
    http::expect(&org, 201, None)?;
    http::expect(
        &browser.get(&admin, &receipt(&org_operation)).await?,
        200,
        None,
    )?;

    let account = format!("/api/v1/platform/accounts/{}", f.target_user);
    let detail = browser.get(&admin, &account).await?;
    http::expect(&detail, 200, None)?;
    let platform_operation = key();
    let platform = browser
        .write_with_headers(
            &admin,
            Method::PUT,
            &format!("{account}/status"),
            &json!({"status":"disabled"}),
            &[
                ("if-match", &tag(&detail)?),
                ("idempotency-key", &platform_operation),
            ],
        )
        .await?;
    http::expect(&platform, 200, None)?;
    http::expect(
        &browser.get(&admin, &receipt(&platform_operation)).await?,
        200,
        None,
    )?;

    let current = browser.get(&iam, PATH).await?;
    http::expect(&current, 200, None)?;
    let version = tag(&current)?;
    let personal_operation = key();
    let updated = browser
        .write_with_headers(
            &iam,
            Method::PUT,
            PATH,
            &json!({"display_name":"独立账户"}),
            &[
                ("if-match", &version),
                ("idempotency-key", &personal_operation),
            ],
        )
        .await?;
    http::expect(&updated, 200, None)?;
    http::expect(
        &browser.get(&iam, &receipt(&personal_operation)).await?,
        200,
        None,
    )?;
    for operation in [org_operation, platform_operation] {
        http::expect(
            &browser.get(&iam, &receipt(&operation)).await?,
            404,
            Some("not_found"),
        )?;
    }
    let profile = browser.get(&iam, PATH).await?;
    http::expect(&profile, 200, None)?;
    ensure!(
        profile.body["display_name"] == "独立账户",
        "personal profile not updated in IAM mode"
    );
    let user = profile.body["user_id"]
        .as_str()
        .context("missing user ID")?;
    ensure!(
        updated.body["user_id"] == user,
        "profile write targeted another account"
    );
    Ok(())
}
