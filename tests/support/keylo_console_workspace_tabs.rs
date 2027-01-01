//! 通过产品路由检查本人页面标签、版本冲突和操作回执。

use super::{
    fixture::OrganizationFixture,
    http::{self, Browser, Reply},
    mfa,
    profile::{receipt, tag},
    support::key,
};
use anyhow::{ensure, Result};
use axum::http::Method;
use serde_json::{json, Value};

const PATH: &str = "/api/v1/account/workspace-tabs";

async fn read(f: &OrganizationFixture, browser: &Browser) -> Result<Reply> {
    let reply = browser.get(&f.router, PATH).await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply
            .headers
            .get("cache-control")
            .is_some_and(|v| v == "no-store"),
        "workspace tabs must not be cached"
    );
    tag(&reply)?;
    Ok(reply)
}

async fn write(
    f: &OrganizationFixture,
    browser: &Browser,
    version: &str,
    operation: &str,
    body: &Value,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            PATH,
            body,
            &[("if-match", version), ("idempotency-key", operation)],
        )
        .await
}

async fn boundaries(f: &OrganizationFixture, version: &str) -> Result<()> {
    let body = json!({"tabs":[]});
    let operation = key();
    let headers = [
        ("if-match", version),
        ("idempotency-key", operation.as_str()),
    ];
    http::expect(
        &http::anonymous_get(&f.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    for header in [
        ("origin", "https://other.example.test"),
        ("x-csrf-token", "invalid"),
    ] {
        let reply = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                PATH,
                &body,
                &[headers[0], headers[1], header],
            )
            .await?;
        http::expect(&reply, 403, Some("permission_denied"))?;
    }
    let missing = f
        .browser
        .write_with_headers(&f.router, Method::PUT, PATH, &body, &[headers[1]])
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    http::expect(
        &f.browser
            .get(&f.router, &format!("{PATH}?user_id=other"))
            .await?,
        400,
        Some("validation_failed"),
    )?;
    for invalid in [
        json!({}),
        json!({"tabs":[{"path":"/setup/admin","pinned":true}]}),
        json!({"tabs":[{"path":"/dashboard","pinned":true}]}),
        json!({"tabs":[{"path":"/organization/dictionaries","pinned":true}]}),
        json!({"tabs":[{"path":"/inbox?token=secret","pinned":false}]}),
        json!({"tabs":[{"path":"https://example.test","pinned":true}]}),
        json!({"tabs":[{"path":"/inbox","pinned":true},{"path":"/inbox","pinned":false}]}),
        json!({"tabs":[{"path":"/inbox"}]}),
        json!({"tabs":[],"user_id":"other"}),
    ] {
        let reply = write(f, &f.browser, version, &operation, &invalid).await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    Ok(())
}

/// 直接写入历史偏好，检查读取只过滤返回值，显式写入才更新记录。
async fn retired_paths(f: &OrganizationFixture) -> Result<()> {
    let user: String = sqlx::query_scalar("SELECT ref_id FROM principals WHERE id = $1")
        .bind(&f.actor)
        .fetch_one(&f.admin)
        .await?;
    let original = read(f, &f.browser).await?;
    let seed = json!([
        {"path":"/inbox","pinned":false},
        {"path":"/announcements","pinned":true},
        {"path":"/dictionaries","pinned":true},
        {"path":"/platform/trust-domains","pinned":false},
        {"path":"/setup/account","pinned":false}
    ]);
    let version: i64 = sqlx::query_scalar(
        "UPDATE users SET console_workspace_tabs = $2 WHERE id = $1 RETURNING console_workspace_tabs_version",
    )
    .bind(&user)
    .bind(sqlx::types::Json(&seed))
    .fetch_one(&f.admin)
    .await?;
    let filtered = read(f, &f.browser).await?;
    let expected = json!({"tabs":[
        {"path":"/inbox","pinned":false},
        {"path":"/dictionaries","pinned":true},
        {"path":"/setup/account","pinned":false}
    ]});
    ensure!(filtered.body == expected, "retired paths were not filtered");
    ensure!(
        tag(&filtered)? != tag(&original)?,
        "seed did not change ETag"
    );
    let (stored, stored_version): (sqlx::types::Json<Value>, i64) = sqlx::query_as(
        "SELECT console_workspace_tabs, console_workspace_tabs_version FROM users WHERE id = $1",
    )
    .bind(&user)
    .fetch_one(&f.admin)
    .await?;
    ensure!(
        stored.0 == seed && stored_version == version,
        "read changed stored preferences"
    );
    let stale = write(f, &f.browser, &tag(&original)?, &key(), &expected).await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let invalid = write(
        f,
        &f.browser,
        &tag(&filtered)?,
        &key(),
        &json!({"tabs":[{"path":"/announcements","pinned":true}]}),
    )
    .await?;
    http::expect(&invalid, 400, Some("validation_failed"))?;
    let saved = write(f, &f.browser, &tag(&filtered)?, &key(), &expected).await?;
    http::expect(&saved, 200, None)?;
    ensure!(
        saved.body == expected && tag(&saved)? != tag(&filtered)?,
        "filtered write did not advance ETag"
    );
    let cleared = write(f, &f.browser, &tag(&saved)?, &key(), &json!({"tabs":[]})).await?;
    http::expect(&cleared, 200, None)?;
    Ok(())
}

async fn lifecycle(f: &OrganizationFixture, other: &Browser) -> Result<()> {
    let initial = read(f, &f.browser).await?;
    let version = tag(&initial)?;
    ensure!(
        initial.body == json!({"tabs":[]}),
        "unexpected initial workspace"
    );
    let unselected = read(f, &f.unselected).await?;
    ensure!(
        tag(&unselected)? == version,
        "unselected session has different workspace"
    );
    let other_before = read(f, other).await?;
    let body = json!({"tabs":[
        {"path":"/inbox","pinned":true},
        {"path":"/organization/applications","pinned":true},
        {"path":"/platform/certificates/workload-identities","pinned":true},
        {"path":"/setup/account","pinned":false}
    ]});
    let operation = key();
    let changed = write(f, &f.browser, &version, &operation, &body).await?;
    http::expect(&changed, 200, None)?;
    ensure!(
        changed.body == body && tag(&changed)? != version,
        "workspace did not change"
    );
    http::expect(
        &f.browser
            .get(&f.router, "/api/v1/platform/workload-identities")
            .await?,
        403,
        Some("permission_denied"),
    )?;
    let replay = write(f, &f.browser, &version, &operation, &body).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        replay.body == changed.body && tag(&replay)? == tag(&changed)?,
        "replay differs"
    );
    let stale = write(f, &f.browser, &version, &key(), &json!({"tabs":[]})).await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let conflict = write(f, &f.browser, &version, &operation, &json!({"tabs":[]})).await?;
    http::expect(&conflict, 409, Some("idempotency_conflict"))?;
    let current = read(f, &f.unselected).await?;
    ensure!(
        current.body == body,
        "workspace did not persist across sessions"
    );
    let other_after = read(f, other).await?;
    ensure!(
        other_before.body == other_after.body && tag(&other_before)? == tag(&other_after)?,
        "another account changed"
    );
    http::expect(
        &f.browser.get(&f.router, &receipt(&operation)).await?,
        200,
        None,
    )?;
    http::expect(
        &other.get(&f.router, &receipt(&operation)).await?,
        404,
        Some("not_found"),
    )?;
    let unchanged = write(f, &f.browser, &tag(&changed)?, &key(), &body).await?;
    http::expect(&unchanged, 200, None)?;
    ensure!(
        tag(&unchanged)? == tag(&changed)?,
        "unchanged workspace advanced version"
    );
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    retired_paths(f).await?;
    let initial = read(f, &f.browser).await?;
    boundaries(f, &tag(&initial)?).await?;
    let (other, _, _) = mfa::sign_in(f).await?;
    lifecycle(f, &other).await
}
