//! Product requests verify isolation, validation, publication and write recovery.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    dictionary_http as d, http,
};
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(crate) async fn input_and_access(f: &BusinessFixture) -> Result<()> {
    let platform = d::platform();
    let org = d::organization(&f.org.organization);
    http::expect(
        &http::anonymous_get(&f.org.router, &platform).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &d::read(f, &f.org.browser, &platform).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &d::read(f, &f.internal_without_role, &platform).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &d::read(f, &f.member, &org).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(&d::read(f, &f.foreign, &org).await?, 404, Some("not_found"))?;
    http::expect(
        &d::read(f, &f.platform, &org).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &d::read(
            f,
            &f.member,
            &d::published(&f.org.foreign_tenant, "example"),
        )
        .await?,
        404,
        Some("not_found"),
    )?;
    // Check the original organization fixture and the selected-organization boundary.
    http::expect(
        &d::read(f, &f.org.unselected, &org).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &d::read(f, &f.org.browser, &d::organization(&f.org.same_tenant)).await?,
        404,
        Some("not_found"),
    )?;
    let members = d::read(f, &f.org.browser, &f.org.members_path()).await?;
    http::expect(&members, 200, None)?;
    let members = members.body["items"]
        .as_array()
        .context("missing organization members")?;
    ensure!(
        members.iter().any(|m| m["id"] == f.org.actor)
            && members
                .iter()
                .any(|m| m["user_id"] == f.org.target_user && m["id"] == f.org.target)
            && members
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !members.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect organization membership boundary"
    );
    http::expect(
        &d::read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &d::read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )?;
    check_input(f, &platform).await
}

async fn check_input(f: &BusinessFixture, platform: &str) -> Result<()> {
    for query in [
        "page=0",
        "page_size=101",
        "page=1&page=2",
        "other=1",
        "page=-1",
    ] {
        http::expect(
            &d::read(f, &f.platform, &format!("{platform}?{query}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    for invalid in [
        d::body("Upper"),
        d::body("a-b"),
        d::body("1bad"),
        d::body(&"a".repeat(49)),
        json!({"code":"ok", "name":" bad", "enabled":true, "is_public":true, "items":[]}),
        json!({"code":"ok", "name":"bad\nname", "enabled":true, "is_public":true, "items":[]}),
        json!({"code":"ok", "name":"x", "enabled":true, "is_public":true, "items":[], "extra":1}),
        json!({"code":"ok", "name":"x", "enabled":true, "is_public":true, "items":[{"value":"x","label":"X","enabled":true,"is_public":true},{"value":"x","label":"Y","enabled":true,"is_public":true}]}),
        json!({"code":"ok", "name":"x", "enabled":true, "is_public":true, "items":[{"value":"x ","label":"X","enabled":true,"is_public":true}]}),
        json!({"code":"ok", "name":"x", "enabled":true, "is_public":true, "items":[{"value":"x","label":"X","enabled":true,"is_public":true,"extra":1}]}),
    ] {
        http::expect(
            &d::create(f, &f.platform, platform, &invalid, &d::key()).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let mut too_many = d::body("ok");
    too_many["items"] = json!((0..101)
        .map(|i| json!({"value":i.to_string(),"label":"X","enabled":true,"is_public":true}))
        .collect::<Vec<_>>());
    http::expect(
        &d::create(f, &f.platform, platform, &too_many, &d::key()).await?,
        400,
        Some("validation_failed"),
    )?;
    let body = d::body("example");
    let denied = f
        .platform
        .write_with_headers(
            &f.org.router,
            axum::http::Method::POST,
            platform,
            &body,
            &[("idempotency-key", &d::key()), ("x-csrf-token", "invalid")],
        )
        .await?;
    http::expect(&denied, 403, Some("permission_denied"))?;
    let missing = f.platform.post(&f.org.router, platform, &body).await?;
    http::expect(&missing, 400, Some("validation_failed"))?;
    Ok(())
}

pub(crate) async fn lifecycle(f: &BusinessFixture) -> Result<()> {
    let code = "shared";
    let body = d::body(code);
    let platform = d::platform();
    let org = d::organization(&f.org.organization);
    let foreign = d::organization(&f.org.foreign_tenant);
    let operation = d::key();
    let first = d::create(f, &f.platform, &platform, &body, &operation).await?;
    http::expect(&first, 201, None)?;
    ensure!(
        first.body == body,
        "create did not return complete ordered dictionary"
    );
    d::etag(&first)?;
    let invalid_post = f
        .platform
        .write_with_headers(
            &f.org.router,
            axum::http::Method::POST,
            &platform,
            &body,
            &[
                ("idempotency-key", &d::key()),
                ("if-match", d::etag(&first)?),
            ],
        )
        .await?;
    http::expect(&invalid_post, 400, Some("validation_failed"))?;
    d::expect_replay(
        &first,
        &d::create(f, &f.platform, &platform, &body, &operation).await?,
    )?;
    let duplicate = d::key();
    http::expect(
        &d::create(f, &f.platform, &platform, &body, &duplicate).await?,
        409,
        Some("duplicate_code"),
    )?;
    check_receipt(f, &f.platform, &duplicate, "failed", Some("duplicate_code")).await?;
    http::expect(
        &d::create(f, &f.platform, &platform, &body, &duplicate).await?,
        409,
        Some("duplicate_code"),
    )?;
    let org_created = d::create(f, &f.org.browser, &org, &body, &d::key()).await?;
    http::expect(&org_created, 201, None)?;
    let foreign_created = d::create(f, &f.foreign, &foreign, &body, &d::key()).await?;
    http::expect(&foreign_created, 201, None)?;
    let path = format!("{platform}/{code}");
    let read = d::read(f, &f.platform, &path).await?;
    http::expect(&read, 200, None)?;
    ensure!(
        read.body == body && d::etag(&read)? == d::etag(&first)?,
        "detail differs from creation"
    );
    check_public(f, code).await?;
    check_replace(f, &path, &read).await?;
    for code in ["alpha", "zulu"] {
        http::expect(
            &d::create(f, &f.platform, &platform, &d::body(code), &d::key()).await?,
            201,
            None,
        )?;
    }
    let page = d::read(f, &f.platform, &format!("{platform}?page=1&page_size=2")).await?;
    http::expect(&page, 200, None)?;
    let items = page.body["items"]
        .as_array()
        .context("missing dictionary list")?;
    ensure!(
        items.len() == 2
            && items[0]["code"] == "alpha"
            && items[1]["code"] == "shared"
            && page.body["pagination"]["total"] == 3
            && page.body["pagination"]["total_pages"] == 2,
        "dictionary pagination is not stable"
    );
    let org_read = d::read(f, &f.org.browser, &format!("{org}/shared")).await?;
    http::expect(&org_read, 200, None)?;
    ensure!(org_read.body == body, "organization dictionary differs");
    check_organization_publication(f, &org, &org_read).await?;
    Ok(())
}

async fn check_organization_publication(
    f: &BusinessFixture,
    collection: &str,
    original: &http::Reply,
) -> Result<()> {
    let path = format!("{collection}/shared");
    let published = d::published(&f.org.organization, "shared");
    let mut hidden = d::body("shared");
    hidden["is_public"] = json!(false);
    let result = d::replace(
        f,
        &f.org.browser,
        &path,
        &hidden,
        d::etag(original)?,
        &d::key(),
    )
    .await?;
    http::expect(&result, 200, None)?;
    http::expect(
        &d::read(f, &f.member, &published).await?,
        404,
        Some("not_found"),
    )?;
    hidden["is_public"] = json!(true);
    hidden["enabled"] = json!(false);
    let disabled = d::replace(
        f,
        &f.org.browser,
        &path,
        &hidden,
        d::etag(&result)?,
        &d::key(),
    )
    .await?;
    http::expect(&disabled, 200, None)?;
    http::expect(
        &d::read(f, &f.member, &published).await?,
        404,
        Some("not_found"),
    )?;
    let restored = d::replace(
        f,
        &f.org.browser,
        &path,
        &d::body("shared"),
        d::etag(&disabled)?,
        &d::key(),
    )
    .await?;
    http::expect(&restored, 200, None)?;
    check_public(f, "shared").await
}

async fn check_public(f: &BusinessFixture, code: &str) -> Result<()> {
    let expected = json!({"code":code,"name":"Example","items":[{"value":"b","label":"Second"}]});
    let public = http::anonymous_get(&f.org.router, &d::public(code)).await?;
    http::expect(&public, 200, None)?;
    ensure!(
        public.body == expected,
        "anonymous dictionary exposed hidden items or fields"
    );
    let published = d::read(f, &f.member, &d::published(&f.org.organization, code)).await?;
    http::expect(&published, 200, None)?;
    ensure!(
        published.body == expected,
        "published dictionary exposed hidden items or fields"
    );
    http::expect(
        &http::anonymous_get(&f.org.router, &d::published(&f.org.organization, code)).await?,
        401,
        Some("unauthenticated"),
    )?;
    Ok(())
}

async fn check_replace(f: &BusinessFixture, path: &str, read: &http::Reply) -> Result<()> {
    let old = d::etag(read)?;
    let missing_version = f
        .platform
        .write_with_headers(
            &f.org.router,
            axum::http::Method::PUT,
            path,
            &d::body("shared"),
            &[("idempotency-key", &d::key())],
        )
        .await?;
    http::expect(&missing_version, 428, Some("version_required"))?;
    let weak_version = d::replace(
        f,
        &f.platform,
        path,
        &d::body("shared"),
        "W/\"weak\"",
        &d::key(),
    )
    .await?;
    http::expect(&weak_version, 400, Some("validation_failed"))?;
    let mut changed = d::body("shared");
    changed["enabled"] = json!(false);
    let operation = d::key();
    let result = d::replace(f, &f.platform, path, &changed, old, &operation).await?;
    http::expect(&result, 200, None)?;
    ensure!(
        result.body == changed && d::etag(&result)? != old,
        "replacement did not change version"
    );
    d::expect_replay(
        &result,
        &d::replace(f, &f.platform, path, &changed, old, &operation).await?,
    )?;
    http::expect(
        &http::anonymous_get(&f.org.router, &d::public("shared")).await?,
        404,
        Some("not_found"),
    )?;
    let stale = d::key();
    http::expect(
        &d::replace(f, &f.platform, path, &changed, old, &stale).await?,
        412,
        Some("version_conflict"),
    )?;
    check_receipt(f, &f.platform, &stale, "failed", Some("version_conflict")).await?;
    http::expect(
        &d::replace(f, &f.platform, path, &changed, old, &stale).await?,
        412,
        Some("version_conflict"),
    )?;
    let restored = d::replace(
        f,
        &f.platform,
        path,
        &d::body("shared"),
        d::etag(&result)?,
        &d::key(),
    )
    .await?;
    http::expect(&restored, 200, None)?;
    ensure!(
        d::etag(&restored)? != old && d::etag(&restored)? != d::etag(&result)?,
        "version reused after restoring content"
    );
    http::expect(
        &d::replace(f, &f.platform, path, &d::body("shared"), old, &d::key()).await?,
        412,
        Some("version_conflict"),
    )?;
    let replay_after_restore = d::replace(f, &f.platform, path, &changed, old, &operation).await?;
    d::expect_replay(&result, &replay_after_restore)?;
    let current = d::read(f, &f.platform, path).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        d::etag(&current)? == d::etag(&restored)?,
        "replay changed the restored version"
    );
    let mut different = changed.clone();
    different["name"] = json!("Different");
    http::expect(
        &d::replace(f, &f.platform, path, &different, old, &operation).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    check_receipt(f, &f.platform, &operation, "completed", None).await?;
    Ok(())
}

async fn check_receipt(
    f: &BusinessFixture,
    browser: &http::Browser,
    key: &str,
    status: &str,
    code: Option<&str>,
) -> Result<()> {
    let receipt = d::read(f, browser, &format!("/api/v1/operations/{key}")).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == status && code.is_none_or(|c| receipt.body["error"]["code"] == c),
        "incorrect dictionary receipt"
    );
    if let Some(code) = code {
        let audit = d::read(
            f,
            browser,
            &format!("/api/v1/platform/audit-events?operation_id={key}"),
        )
        .await?;
        http::expect(&audit, 200, None)?;
        let items = audit.body["items"]
            .as_array()
            .context("missing failed audit")?;
        let action = if code == "duplicate_code" {
            "dictionary.create"
        } else {
            "dictionary.replace"
        };
        ensure!(
            items.len() == 1
                && items[0]["action"] == action
                && items[0]["target_type"] == "dictionary"
                && items[0]["target_id"] == "shared"
                && items[0]["result"] == "failed",
            "incorrect failed audit"
        );
    }
    Ok(())
}

pub(crate) async fn revocation(f: &BusinessFixture) -> Result<()> {
    keylo::db::revoke_role_from_user(&f.org.admin, &f.platform_user, PLATFORM_ADMIN).await?;
    http::expect(
        &d::read(f, &f.platform, &d::platform()).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &d::create(
            f,
            &f.platform,
            &d::platform(),
            &d::body("revoked"),
            &d::key(),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    // Public data remains available independently of the revoked session permission.
    check_public(f, "shared").await
}
