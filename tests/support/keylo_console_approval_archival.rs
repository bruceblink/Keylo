//! Verify that organization archival has its own workflow and still enforces live permissions.

use super::{announcements as a, approvals as p, business::BusinessFixture, fixture, http};
use anyhow::{ensure, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;

const ARCHIVE: &str = "announcement_archive";

pub(crate) async fn check(f: &BusinessFixture, reviewer: &str) -> Result<()> {
    let publication = p::workflow(f);
    let workflow = publication.replace("announcement-publication", "announcement-archival");
    let initial = p::read(f, &f.org.browser, &workflow).await?;
    let publish_initial = p::read(f, &f.org.browser, &publication).await?;
    http::expect(&initial, 200, None)?;
    ensure!(
        initial.body == json!({"revision":0}) && a::etag(&initial)? != a::etag(&publish_initial)?
    );
    http::expect(
        &p::read(f, &f.member, &workflow).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &p::read(f, &f.foreign, &workflow).await?,
        404,
        Some("not_found"),
    )?;
    let draft_path = format!("{workflow}/draft");
    for (browser, version, status) in [
        (&f.member, a::etag(&initial)?, 403),
        (&f.org.browser, a::etag(&publish_initial)?, 412),
    ] {
        http::expect(
            &p::write(
                f,
                browser,
                Method::PUT,
                &draft_path,
                &json!({"reviewer_member_id":reviewer}),
                version,
                &a::key(),
            )
            .await?,
            status,
            None,
        )?;
    }
    p::configure_workflow(f, reviewer, &workflow).await?;
    ensure!(p::read(f, &f.org.browser, &publication).await?.body == publish_initial.body);

    let draft = p::announcement(f, "Archive approval").await?;
    let item = a::item(&a::organization(&f.org.organization), a::id(&draft)?);
    let status_path = format!("{item}/status");
    let set_status = async |version: &str, status: &str| {
        p::write(
            f,
            &f.org.browser,
            Method::PUT,
            &status_path,
            &json!({"status":status}),
            version,
            &a::key(),
        )
        .await
    };
    // Activating archival leaves direct publication available.
    let published = p::direct(f, &draft).await?;
    http::expect(&published, 200, None)?;
    http::expect(
        &p::submit_kind(f, &f.org.browser, &published, ARCHIVE, &a::key()).await?,
        409,
        Some("invalid_transition"),
    )?;
    let withdrawn = set_status(a::etag(&published)?, "withdrawn").await?;
    http::expect(&withdrawn, 200, None)?;
    let version = a::etag(&withdrawn)?;
    http::expect(
        &set_status(version, "archived").await?,
        409,
        Some("approval_required"),
    )?;
    http::expect(
        &p::submit_kind(f, &f.member, &withdrawn, ARCHIVE, &a::key()).await?,
        403,
        Some("permission_denied"),
    )?;

    let submit_key = a::key();
    let pending = p::submit_kind(f, &f.org.browser, &withdrawn, ARCHIVE, &submit_key).await?;
    http::expect(&pending, 201, None)?;
    ensure!(pending.body["kind"] == ARCHIVE && pending.body["status"] == "pending");
    a::same(
        &pending,
        &p::submit_kind(f, &f.org.browser, &withdrawn, ARCHIVE, &submit_key).await?,
    )?;
    http::expect(
        &p::submit_kind(
            f,
            &f.org.browser,
            &withdrawn,
            "announcement_publish",
            &submit_key,
        )
        .await?,
        409,
        Some("idempotency_conflict"),
    )?;
    http::expect(
        &p::submit_kind(f, &f.org.browser, &withdrawn, ARCHIVE, &a::key()).await?,
        409,
        Some("approval_already_exists"),
    )?;
    let detail = p::detail(f, &f.member, &pending).await?;
    http::expect(&detail, 200, None)?;
    ensure!(detail.body["announcement"]["status"] == "withdrawn");
    http::expect(
        &p::detail(f, &f.foreign, &pending).await?,
        404,
        Some("not_found"),
    )?;
    let vote = json!({"decision":"approve"});
    http::expect(
        &p::change(f, &f.org.browser, &pending, "decision", &vote, &a::key()).await?,
        404,
        Some("not_found"),
    )?;
    let review_permission = "organization.approvals.review";
    set_permission(f, fixture::MEMBER_ROLE, review_permission, false).await?;
    http::expect(
        &p::change(f, &f.member, &pending, "decision", &vote, &a::key()).await?,
        403,
        Some("permission_denied"),
    )?;
    set_permission(f, fixture::MEMBER_ROLE, review_permission, true).await?;
    let approved = p::change(f, &f.member, &pending, "decision", &vote, &a::key()).await?;
    http::expect(&approved, 200, None)?;
    ensure!(approved.body["kind"] == ARCHIVE && approved.body["status"] == "approved");

    let active = p::read(f, &f.org.browser, &workflow).await?;
    http::expect(
        &p::write(
            f,
            &f.org.browser,
            Method::POST,
            &format!("{workflow}/deactivation"),
            &json!({}),
            a::etag(&active)?,
            &a::key(),
        )
        .await?,
        200,
        None,
    )?;
    http::expect(
        &set_status(version, "archived").await?,
        409,
        Some("approval_required"),
    )?;
    let other = p::announcement(f, "After archival deactivation").await?;
    http::expect(
        &p::submit_kind(f, &f.org.browser, &other, ARCHIVE, &a::key()).await?,
        409,
        Some("approval_workflow_inactive"),
    )?;

    let publish_permission = "organization.announcements.publish";
    set_permission(f, fixture::ADMIN_ROLE, publish_permission, false).await?;
    http::expect(
        &p::change(
            f,
            &f.org.browser,
            &approved,
            "execution",
            &json!({}),
            &a::key(),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    set_permission(f, fixture::ADMIN_ROLE, publish_permission, true).await?;
    let key = a::key();
    let result = p::change(f, &f.org.browser, &approved, "execution", &json!({}), &key).await?;
    http::expect(&result, 200, None)?;
    ensure!(result.body["execution_status"] == "succeeded" && result.body["kind"] == ARCHIVE);
    a::same(
        &result,
        &p::change(f, &f.org.browser, &approved, "execution", &json!({}), &key).await?,
    )?;
    ensure!(p::read(f, &f.org.browser, &item).await?.body["status"] == "archived");
    for (target, action) in [
        (a::id(&withdrawn)?, "announcement.archive"),
        (a::id(&result)?, "approval.execute"),
    ] {
        let audit = p::read(
            f,
            &f.org.browser,
            &format!(
                "/api/v1/organizations/{}/audit-events?target_id={target}",
                f.org.organization
            ),
        )
        .await?;
        http::expect(&audit, 200, None)?;
        ensure!(
            audit.body["items"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .filter(|event| event["action"] == action && event["result"] == "success")
                    .count()
                    == 1
            }),
            "missing or repeated archival audit event: {action}"
        );
    }
    check_stale_source(f, reviewer, &workflow).await
}

async fn check_stale_source(f: &BusinessFixture, reviewer: &str, workflow: &str) -> Result<()> {
    p::configure_workflow(f, reviewer, workflow).await?;
    let base = a::organization(&f.org.organization);
    let mut body = a::body("Expired draft for archival", "all");
    body["ends_at"] = json!("2020-01-01T00:00:00Z");
    let draft = a::create(f, &f.org.browser, &base, &body, &a::key()).await?;
    http::expect(&draft, 201, None)?;
    let pending = p::submit_kind(f, &f.org.browser, &draft, ARCHIVE, &a::key()).await?;
    http::expect(&pending, 201, None)?;
    let approved = p::change(
        f,
        &f.member,
        &pending,
        "decision",
        &json!({"decision":"approve"}),
        &a::key(),
    )
    .await?;
    http::expect(&approved, 200, None)?;
    let path = a::item(&base, a::id(&draft)?);
    body["title"] = json!("Changed after approval");
    let changed = a::put(f, &f.org.browser, &path, &body, a::etag(&draft)?, &a::key()).await?;
    http::expect(&changed, 200, None)?;
    let outcome = p::change(
        f,
        &f.org.browser,
        &approved,
        "execution",
        &json!({}),
        &a::key(),
    )
    .await?;
    http::expect(&outcome, 409, Some("source_changed"))?;
    let current = p::read(f, &f.org.browser, &path).await?;
    http::expect(&current, 200, None)?;
    a::same(&changed, &current)
}

async fn set_permission(
    f: &BusinessFixture,
    role: &str,
    permission: &str,
    grant: bool,
) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = $2 ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    sqlx::query(sql)
        .bind(role)
        .bind(permission)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
