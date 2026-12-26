//! Check both scopes through the full announcement state machine.

use super::{announcements as a, business::BusinessFixture, http};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

pub(crate) async fn status(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    previous: &http::Reply,
    value: &str,
    key: &str,
) -> Result<http::Reply> {
    a::put(
        f,
        browser,
        &format!("{path}/status"),
        &json!({"status":value}),
        a::etag(previous)?,
        key,
    )
    .await
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    exercise(f, &f.platform, &a::platform(), "platform").await?;
    exercise(
        f,
        &f.org.browser,
        &a::organization(&f.org.organization),
        "organization",
    )
    .await
}

async fn exercise(
    f: &BusinessFixture,
    browser: &http::Browser,
    collection: &str,
    scope: &str,
) -> Result<()> {
    let body = a::body("Lifecycle secret title", "all");
    let key = a::key();
    let draft = a::create(f, browser, collection, &body, &key).await?;
    http::expect(&draft, 201, None)?;
    ensure!(
        draft.body["scope"] == scope
            && draft.body["status"] == "draft"
            && draft.body["published_at"].is_null()
            && draft.body["title"] == body["title"],
        "incorrect draft"
    );
    let path = a::item(collection, a::id(&draft)?);
    a::same(
        &draft,
        &a::create(f, browser, collection, &body, &key).await?,
    )
    .context("draft creation replay")?;
    let mut different = body.clone();
    different["title"] = json!("Different");
    http::expect(
        &a::create(f, browser, collection, &different, &key).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    let read = a::read(f, browser, &path).await?;
    http::expect(&read, 200, None)?;
    ensure!(
        draft.body == read.body && a::etag(&draft)? == a::etag(&read)?,
        "draft detail differs from creation"
    );
    let invalid_key = a::key();
    let invalid = status(f, browser, &path, &draft, "withdrawn", &invalid_key).await?;
    http::expect(&invalid, 409, Some("invalid_transition"))?;
    check_failure(
        f,
        browser,
        collection,
        &invalid_key,
        a::id(&draft)?,
        "announcement.withdraw",
        "invalid_transition",
    )
    .await?;
    let replace = a::put(f, browser, &path, &different, a::etag(&draft)?, &a::key()).await?;
    http::expect(&replace, 200, None)?;
    ensure!(
        a::etag(&replace)? != a::etag(&draft)?,
        "draft version did not change"
    );
    let stale_key = a::key();
    let stale = a::put(f, browser, &path, &body, a::etag(&draft)?, &stale_key).await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    check_failure(
        f,
        browser,
        collection,
        &stale_key,
        a::id(&draft)?,
        "announcement.replace",
        "version_conflict",
    )
    .await?;
    let publish_key = a::key();
    let published = status(f, browser, &path, &replace, "published", &publish_key).await?;
    http::expect(&published, 200, None)?;
    ensure!(
        published.body["status"] == "published" && published.body["published_at"].is_string(),
        "publication missing timestamp"
    );
    a::same(
        &published,
        &status(f, browser, &path, &replace, "published", &publish_key).await?,
    )
    .context("publication replay")?;
    http::expect(
        &a::put(f, browser, &path, &body, a::etag(&published)?, &a::key()).await?,
        409,
        Some("invalid_transition"),
    )?;
    let withdrawn = status(f, browser, &path, &published, "withdrawn", &a::key()).await?;
    http::expect(&withdrawn, 200, None)?;
    ensure!(
        withdrawn.body["published_at"] == published.body["published_at"],
        "withdrawal lost publication time"
    );
    let reopened = status(f, browser, &path, &withdrawn, "draft", &a::key()).await?;
    http::expect(&reopened, 200, None)?;
    ensure!(
        reopened.body["published_at"].is_null(),
        "reopened draft retained publication time"
    );
    let archived = status(f, browser, &path, &reopened, "archived", &a::key()).await?;
    http::expect(&archived, 200, None)?;
    http::expect(
        &status(f, browser, &path, &archived, "draft", &a::key()).await?,
        409,
        Some("invalid_transition"),
    )?;
    check_audit(
        f,
        browser,
        collection,
        &publish_key,
        a::id(&draft)?,
        "announcement.publish",
        "success",
    )
    .await?;
    Ok(())
}

async fn check_audit(
    f: &BusinessFixture,
    browser: &http::Browser,
    collection: &str,
    key: &str,
    id: &str,
    action: &str,
    result: &str,
) -> Result<()> {
    let base = collection
        .strip_suffix("/announcements")
        .context("invalid test collection")?;
    let audit = a::read(
        f,
        browser,
        &format!("{base}/audit-events?operation_id={key}"),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing announcement audit")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == action
            && events[0]["target_type"] == "announcement"
            && events[0]["target_id"] == id
            && events[0]["result"] == result
            && !events[0].to_string().contains("Private test text")
            && !events[0].to_string().contains("Lifecycle secret title"),
        "incorrect or sensitive announcement audit"
    );
    Ok(())
}

pub(crate) async fn check_failure(
    f: &BusinessFixture,
    browser: &http::Browser,
    collection: &str,
    key: &str,
    id: &str,
    action: &str,
    code: &str,
) -> Result<()> {
    let receipt = a::read(f, browser, &format!("/api/v1/operations/{key}")).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "failed" && receipt.body["error"]["code"] == code,
        "incorrect failed announcement receipt"
    );
    check_audit(f, browser, collection, key, id, action, "failed").await
}

pub(crate) async fn atomicity(f: &BusinessFixture) -> Result<()> {
    let collection = a::organization(&f.org.organization);
    let body: Value = a::body("Atomic", "all");
    let key = a::key();
    sqlx::raw_sql("CREATE FUNCTION test_announcement_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
        CREATE TRIGGER test_announcement_audit_failure BEFORE INSERT ON console_organization_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_announcement_audit_failure();").execute(&f.org.admin).await?;
    let failed = a::create(f, &f.org.browser, &collection, &body, &key).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    let mut tx = f.org.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let operations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1",
    )
    .bind(&key)
    .fetch_one(&mut *tx)
    .await?;
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_organization_announcements WHERE title = 'Atomic'",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    ensure!(
        operations == 0 && rows == 0,
        "audit failure left a partial announcement"
    );
    sqlx::raw_sql(
        "DROP TRIGGER test_announcement_audit_failure ON console_organization_audit_events;
        DROP FUNCTION test_announcement_audit_failure();",
    )
    .execute(&f.org.admin)
    .await?;
    let (first, replay) = tokio::join!(
        a::create(f, &f.org.browser, &collection, &body, &key),
        a::create(f, &f.org.browser, &collection, &body, &key)
    );
    let (first, replay) = (first?, replay?);
    http::expect(&first, 201, None)?;
    a::same(&first, &replay).context("concurrent creation replay")?;
    check_audit(
        f,
        &f.org.browser,
        &collection,
        &key,
        a::id(&first)?,
        "announcement.create",
        "success",
    )
    .await?;
    http::expect(
        &a::read(f, &f.platform, &format!("/api/v1/operations/{key}")).await?,
        404,
        Some("not_found"),
    )
}
