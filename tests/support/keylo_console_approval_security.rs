//! Verify approval participants, current permissions, scope and step-up binding.

use super::{announcements as a, approvals as p, business::BusinessFixture, business_mfa, http};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn check(f: &BusinessFixture, reviewer: &str, runtime: &PgPool) -> Result<()> {
    p::configure(f, reviewer).await?;
    let draft = p::announcement(f, "Scope and version").await?;
    let submitted = p::submit(f, &f.org.browser, &draft, &a::key()).await?;
    http::expect(&submitted, 201, None)?;
    for browser in [
        &f.foreign,
        &f.platform,
        &f.internal_without_role,
        &f.org.unselected,
    ] {
        http::expect(
            &p::detail(f, browser, &submitted).await?,
            404,
            Some("not_found"),
        )?;
    }
    http::expect(
        &p::change(
            f,
            &f.org.browser,
            &submitted,
            "decision",
            &json!({"decision":"approve"}),
            &a::key(),
        )
        .await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &p::read(f, &f.member, &p::workflow(f)).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &http::anonymous_get(&f.org.router, &p::collection(f)).await?,
        401,
        Some("unauthenticated"),
    )?;
    check_members(f).await?;
    check_rls(f, runtime).await?;
    set_review_permission(&f.org.admin, false).await?;
    http::expect(
        &p::detail(f, &f.member, &submitted).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &p::change(
            f,
            &f.member,
            &submitted,
            "decision",
            &json!({"decision":"approve"}),
            &a::key(),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    set_review_permission(&f.org.admin, true).await?;
    p::configure(f, &f.org.actor).await?;
    let own = p::announcement(f, "Self approval").await?;
    http::expect(
        &p::submit(f, &f.org.browser, &own, &a::key()).await?,
        409,
        Some("reviewer_unavailable"),
    )?;
    let approved = p::change(
        f,
        &f.member,
        &submitted,
        "decision",
        &json!({"decision":"approve"}),
        &a::key(),
    )
    .await?;
    http::expect(&approved, 200, None)?;
    p::configure(f, reviewer).await?;
    Ok(())
}

async fn check_members(f: &BusinessFixture) -> Result<()> {
    let platform = p::read(f, &f.platform, "/api/v1/session").await?;
    ensure!(
        platform.body["user"]["id"] == f.platform_user,
        "incorrect platform identity"
    );
    let members = p::read(f, &f.org.browser, &f.org.members_path()).await?;
    let items = members.body["items"]
        .as_array()
        .context("missing members")?;
    ensure!(
        items
            .iter()
            .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && items.iter().any(|m| m["id"] == f.org.disabled)
            && !items.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect organization members"
    );
    http::expect(
        &p::read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &p::read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )?;
    Ok(())
}

async fn check_rls(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let mut tx = runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let global: i64 = sqlx::query_scalar("SELECT count(*) FROM console_approval_requests")
        .fetch_one(&mut *tx)
        .await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.same_tenant).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.same_tenant)
        .execute(&mut *tx)
        .await?;
    let other: i64 = sqlx::query_scalar("SELECT count(*) FROM console_approval_requests")
        .fetch_one(&mut *tx)
        .await?;
    tx.rollback().await?;
    ensure!(
        global == 0 && other == 0,
        "approval RLS exposed another scope"
    );
    Ok(())
}

async fn set_review_permission(admin: &PgPool, enabled: bool) -> Result<()> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let sql = if enabled {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT 'keylo-console-org-member', id FROM permissions
         WHERE name = 'organization.approvals.review' ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = 'keylo-console-org-member'
         AND permission_id IN (SELECT id FROM permissions WHERE name = 'organization.approvals.review')"
    };
    sqlx::query(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn step_up(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let draft = p::announcement(f, "MFA approval").await?;
    let key = a::key();
    let required = p::submit(f, &browser, &draft, &key).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"].as_str().context("missing proof")?;
    let other = p::announcement(f, "Different approval").await?;
    let headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", a::etag(&other)?),
        ("x-step-up-proof", proof),
    ];
    let mismatch = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &p::collection(f),
            &json!({"kind":"announcement_publish","announcement_id":a::id(&other)?}),
            &headers,
        )
        .await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", a::etag(&draft)?),
        ("x-step-up-proof", proof),
    ];
    let submitted = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &p::collection(f),
            &json!({"kind":"announcement_publish","announcement_id":a::id(&draft)?}),
            &headers,
        )
        .await?;
    http::expect(&submitted, 201, None)?;
    http::expect(
        &p::change(f, &browser, &submitted, "withdrawal", &json!({}), &a::key()).await?,
        200,
        None,
    )
}
