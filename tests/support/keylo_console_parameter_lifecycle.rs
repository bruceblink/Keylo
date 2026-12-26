//! Verify effective values, version changes, replay and transactional audit.

use super::{business::BusinessFixture, http, parameters as p};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

fn expected(
    key: &str,
    kind: &str,
    value: Value,
    default: Value,
    overridable: bool,
    overridden: bool,
) -> Value {
    json!({"key":key,"value_type":kind,"value":value,"default_value":default,
        "overridable":overridable,"overridden":overridden})
}

async fn read_expected(
    f: &BusinessFixture,
    browser: &http::Browser,
    path: &str,
    expected: &Value,
) -> Result<http::Reply> {
    let reply = p::read(f, browser, path).await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body == *expected,
        "incorrect parameter representation"
    );
    p::etag(&reply)?;
    Ok(reply)
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let list = p::read(f, &f.platform, &p::platform()).await?;
    http::expect(&list, 200, None)?;
    let items = list.body["items"]
        .as_array()
        .context("missing platform parameters")?;
    ensure!(
        items.len() == 3
            && items[0]["key"] == p::LIMIT
            && items[1]["key"] == p::ACTIVITY
            && items[2]["key"] == p::WELCOME
            && list.body["pagination"]["total"] == 3,
        "parameter list is not stable"
    );
    let page = p::read(
        f,
        &f.platform,
        &format!("{}?page=2&page_size=2", p::platform()),
    )
    .await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["items"] == json!([items[2]]) && page.body["pagination"]["total_pages"] == 2,
        "incorrect parameter pagination"
    );
    for (key, kind, value) in [
        (p::WELCOME, "string", json!("")),
        (p::LIMIT, "integer", json!(5)),
        (p::ACTIVITY, "boolean", json!(true)),
    ] {
        let expected = expected(key, kind, value.clone(), value, true, false);
        read_expected(f, &f.platform, &p::item(&p::platform(), key), &expected).await?;
        read_expected(
            f,
            &f.org.browser,
            &p::item(&p::organization(&f.org.organization), key),
            &expected,
        )
        .await?;
    }
    check_types(f).await?;
    check_inheritance(f).await
}

async fn check_types(f: &BusinessFixture) -> Result<()> {
    for (key, invalid) in [
        (p::LIMIT, json!(0)),
        (p::LIMIT, json!(11)),
        (p::LIMIT, json!(1.5)),
        (p::LIMIT, json!("5")),
        (p::ACTIVITY, json!(1)),
        (p::ACTIVITY, json!("true")),
    ] {
        let path = p::item(&p::platform(), key);
        let read = p::read(f, &f.platform, &path).await?;
        http::expect(&read, 200, None)?;
        let reply = p::replace(
            f,
            &f.platform,
            &path,
            &json!({"value":invalid,"overridable":true}),
            p::etag(&read)?,
            &p::key(),
        )
        .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    // Both inclusive bounds and Unicode character count are valid.
    for value in [1, 10] {
        let path = p::item(&p::platform(), p::LIMIT);
        let read = p::read(f, &f.platform, &path).await?;
        let result = p::replace(
            f,
            &f.platform,
            &path,
            &json!({"value":value,"overridable":true}),
            p::etag(&read)?,
            &p::key(),
        )
        .await?;
        http::expect(&result, 200, None)?;
        ensure!(result.body["value"] == value, "integer value changed type");
    }
    let path = p::item(&p::platform(), p::WELCOME);
    let read = p::read(f, &f.platform, &path).await?;
    let result = p::replace(
        f,
        &f.platform,
        &path,
        &json!({"value":"界".repeat(120),"overridable":true}),
        p::etag(&read)?,
        &p::key(),
    )
    .await?;
    http::expect(&result, 200, None)?;
    let restored = p::replace(
        f,
        &f.platform,
        &path,
        &json!({"value":"","overridable":true}),
        p::etag(&result)?,
        &p::key(),
    )
    .await?;
    http::expect(&restored, 200, None)?;
    Ok(())
}

async fn check_inheritance(f: &BusinessFixture) -> Result<()> {
    let platform = p::item(&p::platform(), p::WELCOME);
    let org = p::item(&p::organization(&f.org.organization), p::WELCOME);
    let original = p::read(f, &f.org.browser, &org).await?;
    let key = p::key();
    let local_body = json!({"value":"Local value"});
    let local = p::replace(
        f,
        &f.org.browser,
        &org,
        &local_body,
        p::etag(&original)?,
        &key,
    )
    .await?;
    http::expect(&local, 200, None)?;
    ensure!(
        local.body
            == expected(
                p::WELCOME,
                "string",
                json!("Local value"),
                json!(""),
                true,
                true
            ),
        "incorrect override"
    );
    let platform_original = p::read(f, &f.platform, &platform).await?;
    let global = p::replace(
        f,
        &f.platform,
        &platform,
        &json!({"value":"Global value","overridable":true}),
        p::etag(&platform_original)?,
        &p::key(),
    )
    .await?;
    http::expect(&global, 200, None)?;
    let inherited = read_expected(
        f,
        &f.org.browser,
        &org,
        &expected(
            p::WELCOME,
            "string",
            json!("Local value"),
            json!("Global value"),
            true,
            true,
        ),
    )
    .await?;
    ensure!(
        p::etag(&inherited)? != p::etag(&local)?,
        "platform change did not update organization version"
    );
    let disabled = p::replace(
        f,
        &f.platform,
        &platform,
        &json!({"value":"Global value","overridable":false}),
        p::etag(&global)?,
        &p::key(),
    )
    .await?;
    http::expect(&disabled, 200, None)?;
    let blocked = read_expected(
        f,
        &f.org.browser,
        &org,
        &expected(
            p::WELCOME,
            "string",
            json!("Global value"),
            json!("Global value"),
            false,
            false,
        ),
    )
    .await?;
    check_disabled(f, &org, &blocked).await?;
    let history = OverrideHistory {
        original,
        local,
        global,
        platform_original,
        key,
    };
    check_restoration(f, &history, &disabled).await
}

struct OverrideHistory {
    original: http::Reply,
    local: http::Reply,
    global: http::Reply,
    platform_original: http::Reply,
    key: String,
}

async fn check_restoration(
    f: &BusinessFixture,
    history: &OverrideHistory,
    disabled: &http::Reply,
) -> Result<()> {
    let platform = p::item(&p::platform(), p::WELCOME);
    let org = p::item(&p::organization(&f.org.organization), p::WELCOME);
    let local_body = json!({"value":"Local value"});
    let enabled = p::replace(
        f,
        &f.platform,
        &platform,
        &json!({"value":"Global value","overridable":true}),
        p::etag(disabled)?,
        &p::key(),
    )
    .await?;
    http::expect(&enabled, 200, None)?;
    let restored = read_expected(
        f,
        &f.org.browser,
        &org,
        &expected(
            p::WELCOME,
            "string",
            json!("Local value"),
            json!("Global value"),
            true,
            true,
        ),
    )
    .await?;
    ensure!(
        p::etag(&restored)? != p::etag(&history.local)?,
        "organization version was reused"
    );
    p::replay(
        f,
        &f.org.browser,
        &org,
        &local_body,
        p::etag(&history.original)?,
        &history.key,
        &history.local,
    )
    .await?;
    let replayed = p::read(f, &f.org.browser, &org).await?;
    ensure!(
        p::etag(&replayed)? == p::etag(&restored)?,
        "replay changed current version"
    );
    let reset_key = p::key();
    let reset = p::replace(
        f,
        &f.org.browser,
        &org,
        &json!({"value":null}),
        p::etag(&restored)?,
        &reset_key,
    )
    .await?;
    http::expect(&reset, 200, None)?;
    check_audit(f, &reset_key, "parameter.reset", p::WELCOME).await?;
    ensure!(
        reset.body
            == expected(
                p::WELCOME,
                "string",
                json!("Global value"),
                json!("Global value"),
                true,
                false
            )
            && p::etag(&reset)? != p::etag(&restored)?,
        "reset did not restore inheritance"
    );
    let stale = p::replace(
        f,
        &f.org.browser,
        &org,
        &local_body,
        p::etag(&history.local)?,
        &p::key(),
    )
    .await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let conflict = p::replace(
        f,
        &f.org.browser,
        &org,
        &json!({"value":"Different"}),
        p::etag(&history.original)?,
        &history.key,
    )
    .await?;
    http::expect(&conflict, 409, Some("idempotency_conflict"))?;
    check_platform_aba(f, history, &enabled, &reset).await
}

async fn check_platform_aba(
    f: &BusinessFixture,
    history: &OverrideHistory,
    enabled: &http::Reply,
    reset: &http::Reply,
) -> Result<()> {
    let platform = p::item(&p::platform(), p::WELCOME);
    let org = p::item(&p::organization(&f.org.organization), p::WELCOME);
    let local_body = json!({"value":"Local value"});
    let back = p::replace(
        f,
        &f.platform,
        &platform,
        &json!({"value":"","overridable":true}),
        p::etag(enabled)?,
        &p::key(),
    )
    .await?;
    http::expect(&back, 200, None)?;
    ensure!(
        p::etag(&back)? != p::etag(&history.global)?
            && p::etag(&back)? != p::etag(&history.platform_original)?,
        "platform version was reused"
    );
    let stale_global = p::replace(
        f,
        &f.platform,
        &platform,
        &json!({"value":"","overridable":true}),
        p::etag(&history.platform_original)?,
        &p::key(),
    )
    .await?;
    http::expect(&stale_global, 412, Some("version_conflict"))?;
    let new_org = p::read(f, &f.org.browser, &org).await?;
    ensure!(
        p::etag(&new_org)? != p::etag(reset)?,
        "platform change did not invalidate inherited version"
    );
    let cross_scope = p::replace(
        f,
        &f.org.browser,
        &org,
        &local_body,
        p::etag(&back)?,
        &p::key(),
    )
    .await?;
    http::expect(&cross_scope, 412, Some("version_conflict"))?;
    check_organization_aba(f, &org, &new_org).await
}

async fn check_organization_aba(
    f: &BusinessFixture,
    org: &str,
    original: &http::Reply,
) -> Result<()> {
    let changed = p::replace(
        f,
        &f.org.browser,
        org,
        &json!({"value":"Temporary"}),
        p::etag(original)?,
        &p::key(),
    )
    .await?;
    http::expect(&changed, 200, None)?;
    let reset = p::replace(
        f,
        &f.org.browser,
        org,
        &json!({"value":null}),
        p::etag(&changed)?,
        &p::key(),
    )
    .await?;
    http::expect(&reset, 200, None)?;
    ensure!(
        reset.body == original.body && p::etag(&reset)? != p::etag(original)?,
        "organization version was reused after reset"
    );
    let stale = p::replace(
        f,
        &f.org.browser,
        org,
        &json!({"value":"Temporary"}),
        p::etag(original)?,
        &p::key(),
    )
    .await?;
    http::expect(&stale, 412, Some("version_conflict"))
}

async fn check_audit(f: &BusinessFixture, key: &str, action: &str, target: &str) -> Result<()> {
    let path = format!(
        "/api/v1/organizations/{}/audit-events?operation_id={key}",
        f.org.organization
    );
    let audit = p::read(f, &f.org.browser, &path).await?;
    http::expect(&audit, 200, None)?;
    let items = audit.body["items"]
        .as_array()
        .context("missing parameter audit")?;
    ensure!(
        items.len() == 1
            && items[0]["action"] == action
            && items[0]["target_type"] == "parameter"
            && items[0]["target_id"] == target
            && items[0]["result"] == "success"
            && items[0].get("value").is_none(),
        "incorrect parameter audit"
    );
    Ok(())
}

pub(crate) async fn atomicity(f: &BusinessFixture) -> Result<()> {
    let path = p::item(&p::organization(&f.org.organization), p::ACTIVITY);
    let before = p::read(f, &f.org.browser, &path).await?;
    http::expect(&before, 200, None)?;
    let key = p::key();
    sqlx::raw_sql("CREATE FUNCTION test_parameter_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
        CREATE TRIGGER test_parameter_audit_failure BEFORE INSERT ON console_organization_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_parameter_audit_failure();").execute(&f.org.admin).await?;
    let failed = p::replace(
        f,
        &f.org.browser,
        &path,
        &json!({"value":false}),
        p::etag(&before)?,
        &key,
    )
    .await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    let after = p::read(f, &f.org.browser, &path).await?;
    ensure!(
        before.body == after.body && p::etag(&before)? == p::etag(&after)?,
        "failed audit changed parameter"
    );
    http::expect(
        &p::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?,
        404,
        Some("not_found"),
    )?;
    sqlx::raw_sql(
        "DROP TRIGGER test_parameter_audit_failure ON console_organization_audit_events;
        DROP FUNCTION test_parameter_audit_failure();",
    )
    .execute(&f.org.admin)
    .await?;
    let body = json!({"value":false});
    let (first, second) = tokio::join!(
        p::replace(f, &f.org.browser, &path, &body, p::etag(&before)?, &key),
        p::replace(f, &f.org.browser, &path, &body, p::etag(&before)?, &key)
    );
    let (first, second) = (first?, second?);
    http::expect(&first, 200, None)?;
    http::expect(&second, 200, None)?;
    ensure!(
        first.body == second.body && p::etag(&first)? == p::etag(&second)?,
        "concurrent replay changed result"
    );
    let audit = p::read(
        f,
        &f.org.browser,
        &format!(
            "/api/v1/organizations/{}/audit-events?operation_id={key}",
            f.org.organization
        ),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing parameter audit")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == "parameter.replace"
            && events[0]["target_type"] == "parameter"
            && events[0]["target_id"] == p::ACTIVITY
            && events[0]["result"] == "success"
            && events[0].get("value").is_none(),
        "incorrect parameter audit"
    );
    http::expect(
        &p::read(f, &f.platform, &format!("/api/v1/operations/{key}")).await?,
        404,
        Some("not_found"),
    )?;
    Ok(())
}

async fn check_disabled(f: &BusinessFixture, path: &str, blocked: &http::Reply) -> Result<()> {
    for (value, action) in [
        (json!(null), "parameter.reset"),
        (json!("Another value"), "parameter.replace"),
    ] {
        let key = p::key();
        let body = json!({"value":value});
        let reply = p::replace(f, &f.org.browser, path, &body, p::etag(blocked)?, &key).await?;
        http::expect(&reply, 409, Some("override_disabled"))?;
        let replay = p::replace(f, &f.org.browser, path, &body, p::etag(blocked)?, &key).await?;
        http::expect(&replay, 409, Some("override_disabled"))?;
        failed_audit(f, &key, action).await?;
    }
    Ok(())
}

async fn failed_audit(f: &BusinessFixture, key: &str, action: &str) -> Result<()> {
    let receipt = p::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "failed" && receipt.body["error"]["code"] == "override_disabled",
        "incorrect failed receipt"
    );
    let path = format!(
        "/api/v1/organizations/{}/audit-events?operation_id={key}",
        f.org.organization
    );
    let audit = p::read(f, &f.org.browser, &path).await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing parameter audit")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == action
            && events[0]["target_type"] == "parameter"
            && events[0]["target_id"] == p::WELCOME
            && events[0]["result"] == "failed"
            && events[0].get("value").is_none(),
        "incorrect parameter failure audit"
    );
    Ok(())
}
