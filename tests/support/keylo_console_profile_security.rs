//! Check browser boundaries, atomic rollback, MFA binding and repeatable migration.

use super::{
    fixture::OrganizationFixture,
    http, mfa,
    profile::{read, receipt, tag, write, PATH},
    support::{execute_global, key, number_global, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

async fn count(f: &OrganizationFixture, operation: &str) -> Result<i64> {
    number_global(
        &f.admin,
        "SELECT (SELECT count(*) FROM console_organization_operations WHERE operation_id = $1)
              + (SELECT count(*) FROM console_platform_audit_events WHERE operation_id = $1)",
        &[operation],
    )
    .await
}

async fn boundaries(f: &OrganizationFixture) -> Result<()> {
    http::expect(
        &http::anonymous_get(&f.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    let anonymous = http::bootstrap(&f.router).await?;
    let original = read(f, &f.browser).await?;
    let version = tag(&original)?;
    let operation = key();
    let body = json!({"display_name":"测试名称"});
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
    ];
    http::expect(
        &anonymous
            .write_with_headers(&f.router, Method::PUT, PATH, &body, &headers)
            .await?,
        401,
        Some("unauthenticated"),
    )?;
    for extra in [
        ("origin", "https://other.example.test"),
        ("origin", http::ORIGIN),
        ("x-csrf-token", "invalid"),
    ] {
        let reply = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                PATH,
                &body,
                &[headers[0], headers[1], extra],
            )
            .await?;
        http::expect(&reply, 403, Some("permission_denied"))?;
    }
    for invalid in [
        json!({}),
        json!({"display_name":""}),
        json!({"display_name":"  "}),
        json!({"display_name":"a\nb"}),
        json!({"display_name":"名".repeat(101)}),
        json!({"display_name":"name","user_id":"other"}),
        json!({"display_name":123}),
    ] {
        let reply = f
            .browser
            .write_with_headers(&f.router, Method::PUT, PATH, &invalid, &headers)
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    http::expect(
        &f.browser
            .get(&f.router, &format!("{PATH}?user_id=other"))
            .await?,
        400,
        Some("validation_failed"),
    )?;
    let missing = f
        .browser
        .write_with_headers(&f.router, Method::PUT, PATH, &body, &[headers[1]])
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    ensure!(
        count(f, &operation).await? == 0,
        "rejected request persisted"
    );
    Ok(())
}

async fn rollback(f: &OrganizationFixture) -> Result<()> {
    let original = read(f, &f.browser).await?;
    let version = tag(&original)?;
    execute_global(&f.admin,
        "CREATE FUNCTION public.test_reject_profile_audit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN IF NEW.action = 'account.profile.replace' THEN RAISE EXCEPTION 'test audit failure'; END IF;
         RETURN NEW; END $$", &[]).await?;
    execute_global(
        &f.admin,
        "CREATE TRIGGER test_reject_profile_audit BEFORE INSERT ON console_platform_audit_events
         FOR EACH ROW EXECUTE FUNCTION public.test_reject_profile_audit()",
        &[],
    )
    .await?;
    let operation = key();
    let result = write(
        f,
        &f.browser,
        &version,
        &operation,
        &json!({"display_name":"回滚测试"}),
        None,
    )
    .await;
    execute_global(
        &f.admin,
        "DROP TRIGGER test_reject_profile_audit ON console_platform_audit_events",
        &[],
    )
    .await?;
    execute_global(
        &f.admin,
        "DROP FUNCTION public.test_reject_profile_audit()",
        &[],
    )
    .await?;
    http::expect(&result?, 503, Some("unavailable"))?;
    let current = read(f, &f.browser).await?;
    ensure!(
        current.body == original.body
            && tag(&current)? == version
            && count(f, &operation).await? == 0,
        "failed audit left profile changes"
    );
    Ok(())
}

async fn step_up(f: &OrganizationFixture) -> Result<()> {
    let (browser, user, seed) = mfa::sign_in(f).await?;
    let version = tag(&read(f, &browser).await?)?;
    let operation = key();
    let body = json!({"display_name":"认证测试"});
    let required = write(f, &browser, &version, &operation, &body, None).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(f, &operation).await? == 0,
        "verification claimed operation"
    );
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = mfa::next_code(&f.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing verification proof")?;
    let mismatch = write(f, &browser, &version, &key(), &body, Some(proof)).await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let result = write(f, &browser, &version, &operation, &body, Some(proof)).await?;
    http::expect(&result, 200, None)?;
    same_result(
        &result,
        &write(f, &browser, &version, &operation, &body, Some(proof)).await?,
    )?;
    let next = key();
    let reused = write(
        f,
        &browser,
        &tag(&result)?,
        &next,
        &json!({"display_name":null}),
        Some(proof),
    )
    .await?;
    http::expect(&reused, 403, Some("permission_denied"))?;
    ensure!(
        count(f, &next).await? == 0,
        "reused proof claimed operation"
    );
    Ok(())
}

async fn migration(f: &OrganizationFixture) -> Result<()> {
    let original = read(f, &f.browser).await?;
    for _ in 0..2 {
        let mut tx = f.admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(include_str!(
            "../../migrations/20261228040000_add_console_personal_profile.sql"
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    let current = read(f, &f.browser).await?;
    ensure!(
        current.body == original.body && tag(&current)? == tag(&original)?,
        "migration changed profile"
    );
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    boundaries(f).await?;
    rollback(f).await?;
    step_up(f).await?;
    migration(f).await?;
    let operation = key();
    let version = tag(&read(f, &f.browser).await?)?;
    let result = write(
        f,
        &f.browser,
        &version,
        &operation,
        &json!({"display_name":"退出测试"}),
        None,
    )
    .await?;
    http::expect(&result, 200, None)?;
    let (status, _, body) = f
        .browser
        .write_raw(
            &f.router,
            Method::DELETE,
            "/api/v1/session",
            String::new(),
            "application/json",
            &[],
        )
        .await?;
    ensure!(
        status.as_u16() == 204 && body.is_empty(),
        "logout must return an empty 204"
    );
    http::expect(
        &f.browser.get(&f.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &f.browser.get(&f.router, &receipt(&operation)).await?,
        401,
        Some("unauthenticated"),
    )?;
    Ok(())
}
