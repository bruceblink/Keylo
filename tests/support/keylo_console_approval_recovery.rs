//! Verify expiry, source changes and publication rollback against PostgreSQL.

use super::{announcements as a, approvals as p, business::BusinessFixture, http, inbox_approval};
use anyhow::{ensure, Result};
use keylo::keylo_console::approval_expiry;
use serde_json::json;
use sqlx::PgPool;

async fn approved(f: &BusinessFixture, draft: &http::Reply) -> Result<http::Reply> {
    let request = p::submit(f, &f.org.browser, draft, &a::key()).await?;
    http::expect(&request, 201, None)?;
    let result = p::change(
        f,
        &f.member,
        &request,
        "decision",
        &json!({"decision":"approve"}),
        &a::key(),
    )
    .await?;
    http::expect(&result, 200, None)?;
    Ok(result)
}

pub(crate) async fn check(
    f: &BusinessFixture,
    reviewer: &str,
    admin: &PgPool,
    runtime: &PgPool,
) -> Result<()> {
    p::configure(f, reviewer).await?;
    let draft = p::announcement(f, "Changed source").await?;
    let approval = approved(f, &draft).await?;
    let path = a::item(&a::organization(&f.org.organization), a::id(&draft)?);
    let changed = a::put(
        f,
        &f.org.browser,
        &path,
        &a::body("Changed", "all"),
        a::etag(&draft)?,
        &a::key(),
    )
    .await?;
    http::expect(&changed, 200, None)?;
    http::expect(
        &p::change(
            f,
            &f.org.browser,
            &approval,
            "execution",
            &json!({}),
            &a::key(),
        )
        .await?,
        409,
        Some("source_changed"),
    )?;
    let detail = p::detail(f, &f.org.browser, &approval).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["execution_status"] == "failed"
            && detail.body["failure_code"] == "source_changed",
        "source change was not recorded"
    );
    expire_pending(f, admin, runtime).await?;
    expire_approved(f, admin).await?;
    rollback(f, admin, runtime).await
}

async fn expire(admin: &PgPool, id: &str) -> Result<()> {
    let mut tx = admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    sqlx::query("SELECT set_config('keylo.console_approval_worker', 'on', true)")
        .execute(&mut *tx)
        .await?;
    let updated = sqlx::query(
        "UPDATE console_approval_requests SET created_at = clock_timestamp() - interval '2 days',
         expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    ensure!(
        updated == 1,
        "approval expiry test did not update exactly one request"
    );
    tx.commit().await?;
    Ok(())
}

async fn expire_pending(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let draft = p::announcement(f, "Expiry").await?;
    let request = p::submit(f, &f.org.browser, &draft, &a::key()).await?;
    http::expect(&request, 201, None)?;
    expire(admin, a::id(&request)?).await?;
    let assigned = p::read(f, &f.member, &format!("{}?view=assigned", p::collection(f))).await?;
    http::expect(&assigned, 200, None)?;
    ensure!(
        !assigned.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == request.body["id"]),
        "expired request remained in assigned queue"
    );
    http::expect(
        &p::change(
            f,
            &f.member,
            &request,
            "decision",
            &json!({"decision":"approve"}),
            &a::key(),
        )
        .await?,
        409,
        Some("approval_expired"),
    )?;
    ensure!(
        approval_expiry::run_once(runtime).await?,
        "expiry worker did not process request"
    );
    let detail = p::detail(f, &f.org.browser, &request).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["status"] == "expired",
        "expiry was not recorded"
    );
    let audit = p::read(
        f,
        &f.org.browser,
        &format!(
            "/api/v1/organizations/{}/audit-events?target_id={}",
            f.org.organization,
            a::id(&request)?
        ),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    ensure!(
        audit.body["items"].as_array().is_some_and(|items| items
            .iter()
            .any(|item| item["action"] == "approval.expire" && item["result"] == "success")),
        "missing expiry audit"
    );
    Ok(())
}

async fn expire_approved(f: &BusinessFixture, admin: &PgPool) -> Result<()> {
    let draft = p::announcement(f, "Approved expiry").await?;
    let approval = approved(f, &draft).await?;
    expire(admin, a::id(&approval)?).await?;
    http::expect(
        &p::change(
            f,
            &f.org.browser,
            &approval,
            "execution",
            &json!({}),
            &a::key(),
        )
        .await?,
        409,
        Some("approval_expired"),
    )?;
    let detail = p::detail(f, &f.org.browser, &approval).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["status"] == "approved"
            && detail.body["execution_status"] == "failed"
            && detail.body["failure_code"] == "approval_expired",
        "expired approved request was not recorded as failed"
    );
    Ok(())
}

async fn rollback(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let draft = p::announcement(f, "Atomic execution").await?;
    let approval = approved(f, &draft).await?;
    sqlx::raw_sql("CREATE FUNCTION test_reject_approval_publish() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.action = 'announcement.publish' THEN RAISE EXCEPTION 'test audit failure'; END IF;
        RETURN NEW; END $$;
        CREATE TRIGGER test_reject_approval_publish BEFORE INSERT ON console_organization_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_reject_approval_publish();")
        .execute(admin).await?;
    let key = a::key();
    let failed = p::change(f, &f.org.browser, &approval, "execution", &json!({}), &key).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    let detail = p::detail(f, &f.org.browser, &approval).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["execution_status"] == "not_started",
        "failed transaction changed approval"
    );
    let path = a::item(&a::organization(&f.org.organization), a::id(&draft)?);
    let unchanged = a::read(f, &f.org.browser, &path).await?;
    http::expect(&unchanged, 200, None)?;
    ensure!(
        unchanged.body["status"] == "draft" && a::etag(&unchanged)? == a::etag(&draft)?,
        "failed transaction published announcement"
    );
    inbox_approval::unpublished(f, a::id(&draft)?).await?;
    sqlx::raw_sql(
        "DROP TRIGGER test_reject_approval_publish ON console_organization_audit_events;
        DROP FUNCTION test_reject_approval_publish();",
    )
    .execute(admin)
    .await?;
    let retried = p::change(f, &f.org.browser, &approval, "execution", &json!({}), &key).await?;
    http::expect(&retried, 200, None)?;
    ensure!(
        retried.body["execution_status"] == "succeeded",
        "retry did not publish"
    );
    inbox_approval::published(f, runtime, a::id(&draft)?).await?;
    Ok(())
}
