//! A failed recipient insert must roll back publication and its operation receipt.

use super::{announcements as a, business::BusinessFixture, http};
use anyhow::{ensure, Result};
use keylo::db;
use serde_json::json;

pub(crate) async fn check(f: &BusinessFixture, _runtime: &sqlx::PgPool) -> Result<()> {
    let collection = a::organization(&f.org.organization);
    let observed = async || -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM console_inbox_delivery_observations WHERE organization_id = $1",
        )
        .bind(&f.org.organization)
        .fetch_one(&f.org.admin)
        .await?)
    };
    let before = observed().await?;
    let draft = a::create(
        f,
        &f.org.browser,
        &collection,
        &a::body("Inbox atomic", "all"),
        &a::key(),
    )
    .await?;
    http::expect(&draft, 201, None)?;
    let path = a::item(&collection, a::id(&draft)?);
    let key = a::key();
    sqlx::raw_sql(
        "CREATE FUNCTION test_inbox_insert_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test inbox failure'; END $$;
        CREATE TRIGGER test_inbox_insert_failure BEFORE INSERT ON console_inbox_messages
        FOR EACH ROW EXECUTE FUNCTION test_inbox_insert_failure();",
    )
    .execute(&f.org.admin)
    .await?;
    let failed = a::put(
        f,
        &f.org.browser,
        &format!("{path}/status"),
        &json!({"status":"published"}),
        a::etag(&draft)?,
        &key,
    )
    .await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    let current = a::read(f, &f.org.browser, &path).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        current.body["status"] == "draft" && a::etag(&current)? == a::etag(&draft)?,
        "failed recipient insertion changed publication"
    );
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let operations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1",
    )
    .bind(&key)
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    ensure!(operations == 0, "failed publication left an operation");
    ensure!(
        observed().await? == before,
        "failed publication was counted"
    );
    sqlx::raw_sql(
        "DROP TRIGGER test_inbox_insert_failure ON console_inbox_messages;
        DROP FUNCTION test_inbox_insert_failure();",
    )
    .execute(&f.org.admin)
    .await?;
    let retry = a::put(
        f,
        &f.org.browser,
        &format!("{path}/status"),
        &json!({"status":"published"}),
        a::etag(&draft)?,
        &key,
    )
    .await?;
    http::expect(&retry, 200, None)?;
    let replay = a::put(
        f,
        &f.org.browser,
        &format!("{path}/status"),
        &json!({"status":"published"}),
        a::etag(&draft)?,
        &key,
    )
    .await?;
    a::same(&retry, &replay)?;
    ensure!(
        observed().await? == before + 1,
        "a publication must be counted once"
    );
    Ok(())
}
