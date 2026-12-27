//! Check hierarchy transitions, conditional writes and atomic receipts.

use super::{
    departments::{body, create, etag, path, update},
    fixture::OrganizationFixture,
    http,
    support::{audit, count, key, receipt, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

async fn add(
    f: &OrganizationFixture,
    code: &str,
    name: &str,
    parent: Option<&str>,
    order: i32,
) -> Result<String> {
    let response = create(f, &f.browser, &key(), &body(code, name, parent, order)).await?;
    http::expect(&response, 201, None)?;
    etag(&response)?;
    Ok(response.body["id"]
        .as_str()
        .context("missing department ID")?
        .into())
}

async fn get(f: &OrganizationFixture, id: &str) -> Result<http::Reply> {
    let reply = f
        .browser
        .get(&f.router, &path(&f.organization, Some(id)))
        .await?;
    http::expect(&reply, 200, None)?;
    etag(&reply)?;
    Ok(reply)
}

async fn change_status(
    f: &OrganizationFixture,
    id: &str,
    version: &str,
    op: &str,
    status: &str,
) -> Result<http::Reply> {
    update(
        f,
        &f.browser,
        id,
        version,
        op,
        &json!({"status":status}),
        true,
    )
    .await
}

async fn verify_event(f: &OrganizationFixture, op: &str, action: &str, id: &str) -> Result<()> {
    http::expect(&f.browser.get(&f.router, &receipt(op)).await?, 200, None)?;
    ensure!(
        count(f, "operations", op).await? == 1 && count(f, "audit", op).await? == 1,
        "department operation or audit duplicated or missing"
    );
    let events = f
        .browser
        .get(&f.router, &format!("{}?operation_id={op}", audit(f)))
        .await?;
    http::expect(&events, 200, None)?;
    let items = events.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        items.len() == 1
            && items[0]["action"] == action
            && items[0]["target_type"] == "department"
            && items[0]["target_id"] == id,
        "incorrect department audit"
    );
    Ok(())
}

async fn check_list(f: &OrganizationFixture, parent: &str, child: &str) -> Result<()> {
    let base = path(&f.organization, None);
    let all = f
        .browser
        .get(&f.router, &format!("{base}?page_size=100"))
        .await?;
    http::expect(&all, 200, None)?;
    let items = all.body["items"]
        .as_array()
        .context("missing department list")?;
    ensure!(
        items.len() == 3 && all.body["pagination"]["total"] == 3,
        "incorrect list size"
    );
    let mut paged = Vec::new();
    for page in 1..=items.len() {
        let result = f
            .browser
            .get(&f.router, &format!("{base}?page={page}&page_size=1"))
            .await?;
        http::expect(&result, 200, None)?;
        ensure!(
            result.body["pagination"]
                == json!({"page":page,"page_size":1,"total":3,"total_pages":3}),
            "incorrect pagination"
        );
        paged.extend(
            result.body["items"]
                .as_array()
                .context("missing page")?
                .iter()
                .cloned(),
        );
    }
    ensure!(paged == *items, "unstable department pagination");
    let direct = f
        .browser
        .get(
            &f.router,
            &format!("{base}?parent_id={parent}&status=active"),
        )
        .await?;
    http::expect(&direct, 200, None)?;
    ensure!(
        direct.body["items"]
            .as_array()
            .is_some_and(|v| v.len() == 1 && v[0]["id"] == child),
        "incorrect direct children"
    );
    let search = f
        .browser
        .get(&f.router, &format!("{base}?q=%20oPs%20"))
        .await?;
    http::expect(&search, 200, None)?;
    ensure!(
        search.body["items"]
            .as_array()
            .is_some_and(|v| v.len() == 1 && v[0]["id"] == parent),
        "case insensitive search failed"
    );
    let literal = f.browser.get(&f.router, &format!("{base}?q=%25")).await?;
    http::expect(&literal, 200, None)?;
    ensure!(
        literal.body["items"] == json!([]),
        "search treated percent as wildcard"
    );
    for query in [
        "page=0",
        "page_size=101",
        "q=",
        "q=a&q=b",
        "status=unknown",
        "parent_id=",
        "unknown=1",
    ] {
        http::expect(
            &f.browser.get(&f.router, &format!("{base}?{query}")).await?,
            400,
            None,
        )?;
    }
    Ok(())
}

async fn check_concurrent(f: &OrganizationFixture, id: &str) -> Result<()> {
    let version = etag(&get(f, id).await?)?;
    let first = body("CHILD", "First change", None, 1);
    let second = body("CHILD", "Second change", None, 2);
    let (a, b) = (key(), key());
    let (a_result, b_result) = tokio::join!(
        update(f, &f.browser, id, &version, &a, &first, false),
        update(f, &f.browser, id, &version, &b, &second, false)
    );
    let (a_result, b_result) = (a_result?, b_result?);
    let codes = (a_result.status.as_u16(), b_result.status.as_u16());
    ensure!(
        matches!(codes, (200, 412) | (412, 200)),
        "concurrent updates did not conflict: {codes:?}"
    );
    let winner = if codes.0 == 200 { &a } else { &b };
    verify_event(f, winner, "department.replace", id).await?;
    let current = get(f, id).await?;
    ensure!(
        current.body
            == if codes.0 == 200 {
                a_result.body
            } else {
                b_result.body
            },
        "concurrent update result was not persisted"
    );
    Ok(())
}

async fn check_invalid(f: &OrganizationFixture, root: &str, child: &str) -> Result<()> {
    for input in [
        json!({"code":"","name":"Name","parent_id":null,"sort_order":0}),
        json!({"code":"A","name":"bad\nname","parent_id":null,"sort_order":0}),
        json!({"code":"x".repeat(65),"name":"Name","parent_id":null,"sort_order":0}),
        json!({"code":"A","name":"x".repeat(129),"parent_id":null,"sort_order":0}),
        json!({"code":"A","name":"Name","sort_order":0}),
        json!({"code":"A","name":"Name","parent_id":null,"sort_order":-1}),
        json!({"code":"A","name":"Name","parent_id":null,"sort_order":0,"active":true}),
    ] {
        http::expect(&create(f, &f.browser, &key(), &input).await?, 400, None)?;
    }
    http::expect(
        &create(f, &f.browser, &key(), &body("OPS", "Duplicate", None, 0)).await?,
        409,
        Some("conflict"),
    )?;
    http::expect(
        &create(
            f,
            &f.browser,
            &key(),
            &body("MISSING", "Missing", Some("missing"), 0),
        )
        .await?,
        404,
        None,
    )?;
    let root_tag = etag(&get(f, root).await?)?;
    http::expect(
        &update(
            f,
            &f.browser,
            root,
            &root_tag,
            &key(),
            &body("OPS", "Ops", Some(child), 0),
            false,
        )
        .await?,
        409,
        Some("invalid_transition"),
    )?;
    http::expect(
        &change_status(f, root, &root_tag, &key(), "disabled").await?,
        409,
        Some("invalid_transition"),
    )?;
    let missing = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path(&f.organization, Some(root)),
            &body("OPS", "Ops", None, 0),
            &[("idempotency-key", &key())],
        )
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    Ok(())
}

async fn rename_parent(f: &OrganizationFixture, root: &str, child: &str) -> Result<()> {
    let before = get(f, child).await?;
    let parent = get(f, root).await?;
    let renamed = update(
        f,
        &f.browser,
        root,
        &etag(&parent)?,
        &key(),
        &body("OPS", "Operations", None, 0),
        false,
    )
    .await?;
    http::expect(&renamed, 200, None)?;
    let after = get(f, child).await?;
    ensure!(
        after.body["parent_name"] == "Operations" && etag(&after)? != etag(&before)?,
        "parent rename did not invalidate child version"
    );
    http::expect(
        &update(
            f,
            &f.browser,
            child,
            &etag(&before)?,
            &key(),
            &body("CHILD", "Child", Some(root), 1),
            false,
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    Ok(())
}

pub(super) async fn check(f: &OrganizationFixture) -> Result<()> {
    let operation = key();
    let input = body(" OPS ", " Ops ", None, 0);
    let first = create(f, &f.browser, &operation, &input).await?;
    http::expect(&first, 201, None)?;
    ensure!(
        first.body["code"] == "OPS"
            && first.body["name"] == "Ops"
            && first.body["parent_id"].is_null()
            && first.body["parent_name"].is_null()
            && first.body["status"] == "active"
            && first.body["child_count"] == 0,
        "invalid created department"
    );
    let root = first.body["id"].as_str().context("missing root ID")?;
    etag(&first)?;
    same_result(&first, &create(f, &f.browser, &operation, &input).await?)?;
    verify_event(f, &operation, "department.create", root).await?;
    let child = add(f, "CHILD", "Child", Some(root), 1).await?;
    let other = add(f, "OTHER", "Other", None, 2).await?;
    let root_detail = get(f, root).await?;
    ensure!(
        root_detail.body["child_count"] == 1 && etag(&root_detail)? != etag(&first)?,
        "child creation did not change parent version"
    );
    let child_detail = get(f, &child).await?;
    ensure!(
        child_detail.body["parent_id"] == root && child_detail.body["parent_name"] == "Ops",
        "incorrect child parent"
    );
    check_list(f, root, &child).await?;
    check_invalid(f, root, &child).await?;
    rename_parent(f, root, &child).await?;
    let child_detail = get(f, &child).await?;
    let op = key();
    let moved = update(
        f,
        &f.browser,
        &child,
        &etag(&child_detail)?,
        &op,
        &body("CHILD", "Child", Some(&other), 1),
        false,
    )
    .await?;
    http::expect(&moved, 200, None)?;
    ensure!(
        moved.body["parent_id"] == other && moved.body["parent_name"] == "Other",
        "move failed"
    );
    verify_event(f, &op, "department.replace", &child).await?;
    let op = key();
    let tag = etag(&get(f, root).await?)?;
    let disabled = change_status(f, root, &tag, &op, "disabled").await?;
    http::expect(&disabled, 200, None)?;
    same_result(
        &disabled,
        &change_status(f, root, &tag, &op, "disabled").await?,
    )?;
    verify_event(f, &op, "department.disable", root).await?;
    let disabled_tag = etag(&disabled)?;
    http::expect(
        &update(
            f,
            &f.browser,
            root,
            &disabled_tag,
            &key(),
            &body("OPS", "Changed", None, 0),
            false,
        )
        .await?,
        409,
        Some("invalid_transition"),
    )?;
    http::expect(
        &create(f, &f.browser, &key(), &body("NO", "No", Some(root), 0)).await?,
        409,
        Some("invalid_transition"),
    )?;
    let noop = change_status(f, root, &disabled_tag, &key(), "disabled").await?;
    http::expect(&noop, 200, None)?;
    ensure!(etag(&noop)? == disabled_tag, "no-op changed version");
    http::expect(
        &change_status(f, root, &tag, &key(), "active").await?,
        412,
        Some("version_conflict"),
    )?;
    let op = key();
    let enabled = change_status(f, root, &disabled_tag, &op, "active").await?;
    http::expect(&enabled, 200, None)?;
    verify_event(f, &op, "department.enable", root).await?;
    check_concurrent(f, &child).await
}
