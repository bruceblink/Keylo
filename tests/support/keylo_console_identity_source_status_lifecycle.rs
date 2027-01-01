//! Verify bound proofs, conflicts, receipts, visibility and revocation.

use super::{business::BusinessFixture, business_mfa, http, support::*};
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(crate) async fn proof(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    source: &str,
    active: bool,
    version: &str,
    operation: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    let required = update(f, browser, source, active, version, operation, None).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(&f.org.admin, operation, false).await? == 0,
        "step-up created a receipt"
    );
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, user, seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    Ok(verified.body["proof"]
        .as_str()
        .context("missing proof")?
        .to_owned())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let initial = version(f, SOURCE).await?;
    let operation = key();
    http::expect(
        &read(f, &browser, "status-org").await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &update(f, &browser, "status-org", false, &initial, &key(), None).await?,
        404,
        Some("not_found"),
    )?;
    let reply = read(f, &browser, SOURCE).await?;
    ensure!(
        reply.body
            == json!({"id":SOURCE,"name":"status-source","display_name":"Status source","source_type":"local_password","active":true,"connection":null}),
        "private fields exposed"
    );
    let p = proof(
        f,
        (&browser, &user, &seed),
        SOURCE,
        false,
        &initial,
        &operation,
    )
    .await?;
    http::expect(
        &update(
            f,
            &browser,
            OIDC,
            false,
            &version(f, OIDC).await?,
            &operation,
            Some(&p),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &update(f, &browser, SOURCE, false, &initial, &key(), Some(&p)).await?,
        403,
        Some("permission_denied"),
    )?;
    let success = update(f, &browser, SOURCE, false, &initial, &operation, Some(&p)).await?;
    http::expect(&success, 200, None)?;
    ensure!(
        success.body["active"] == false && etag(&success)? != initial,
        "status version did not change"
    );
    let replay = update(f, &browser, SOURCE, false, &initial, &operation, None).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        replay.body == success.body && etag(&replay)? == etag(&success)?,
        "replay differs"
    );
    let conflicts = check_conflicts(f, &browser, &initial, etag(&success)?, &p).await?;
    check_receipts(f, &browser, [&operation, &conflicts[0], &conflicts[1]]).await?;
    http::expect(
        &update(f, &browser, SOURCE, true, etag(&success)?, &operation, None).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    check_activity(f, &browser).await?;
    check_revocation(f, &browser, &initial, &operation).await
}

async fn check_conflicts(
    f: &BusinessFixture,
    browser: &http::Browser,
    initial: &str,
    current: &str,
    proof: &str,
) -> Result<[String; 2]> {
    let used = update(f, browser, SOURCE, true, current, &key(), Some(proof)).await?;
    http::expect(&used, 403, Some("permission_denied"))?;
    let stale_op = key();
    http::expect(
        &update(f, browser, SOURCE, true, initial, &stale_op, None).await?,
        412,
        Some("version_conflict"),
    )?;
    let unchanged_op = key();
    http::expect(
        &update(f, browser, SOURCE, false, current, &unchanged_op, None).await?,
        409,
        Some("invalid_transition"),
    )?;
    Ok([stale_op, unchanged_op])
}

async fn check_receipts(
    f: &BusinessFixture,
    browser: &http::Browser,
    operations: [&str; 3],
) -> Result<()> {
    for op in operations {
        ensure!(
            count(&f.org.admin, op, false).await? == 1 && count(&f.org.admin, op, true).await? == 1,
            "missing receipt or audit"
        );
        http::expect(
            &browser
                .get(&f.org.router, &format!("/api/v1/operations/{op}"))
                .await?,
            200,
            None,
        )?;
    }
    Ok(())
}

async fn check_activity(f: &BusinessFixture, browser: &http::Browser) -> Result<()> {
    let dashboard = browser
        .get(&f.org.router, "/api/v1/platform/dashboard/insights")
        .await?;
    http::expect(&dashboard, 200, None)?;
    ensure!(
        dashboard.body["recent"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                r["action"] == "identity_source.disable" && r["module"] == "identity_sources"
            })
        }),
        "missing dashboard action"
    );
    let workbench = browser.get(&f.org.router, "/api/v1/workbench").await?;
    http::expect(&workbench, 200, None)?;
    ensure!(
        workbench.body["recent_activity"]
            .as_array()
            .is_some_and(|rows| rows
                .iter()
                .any(|r| r["action"] == "identity_source.disable")),
        "missing workbench action"
    );
    Ok(())
}

async fn check_revocation(
    f: &BusinessFixture,
    browser: &http::Browser,
    initial: &str,
    operation: &str,
) -> Result<()> {
    // The same role loses access to both write and receipt as soon as either permission is revoked.
    for permission in ["keylo-console-platform-identity-sources-read", WRITE_ID] {
        ensure!(
            keylo::db::revoke_permission_from_role(
                &f.org.admin,
                super::business::PLATFORM_ADMIN,
                permission
            )
            .await?
        );
        http::expect(
            &browser
                .get(&f.org.router, &format!("/api/v1/operations/{operation}"))
                .await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &update(f, browser, SOURCE, false, initial, operation, None).await?,
            403,
            Some("permission_denied"),
        )?;
        keylo::db::assign_permission_to_role(
            &f.org.admin,
            super::business::PLATFORM_ADMIN,
            permission,
        )
        .await?;
    }
    Ok(())
}
