//! Exercise dictionary deletion through the product router and isolated PostgreSQL.

use super::{
    business::BusinessFixture,
    business_mfa, dictionary_http as d,
    http::{self, Browser, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{db, keylo_console::dictionary_job_worker};
use serde_json::{json, Value};
use sqlx::PgPool;

async fn delete(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<Reply> {
    let (status, headers, body) = browser
        .write_raw(
            &f.org.router,
            Method::DELETE,
            path,
            String::new(),
            "application/json",
            headers,
        )
        .await?;
    Ok(Reply {
        status,
        headers,
        body: serde_json::from_slice(&body)?,
    })
}

async fn create_disabled(
    f: &BusinessFixture,
    browser: &Browser,
    base: &str,
    code: &str,
) -> Result<String> {
    let mut body = d::body(code);
    body["enabled"] = json!(false);
    let reply = d::create(f, browser, base, &body, &d::key()).await?;
    http::expect(&reply, 201, None)?;
    Ok(d::etag(&reply)?.to_owned())
}

fn jobs_path(f: &BusinessFixture) -> String {
    format!("/api/v1/organizations/{}/jobs", f.org.organization)
}

async fn submit_export(f: &BusinessFixture, code: &str, version: &str) -> Result<Reply> {
    f.org
        .browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &jobs_path(f),
            &json!({"kind":"dictionary_csv_export","dictionary_code":code}),
            &[("idempotency-key", &d::key()), ("if-match", version)],
        )
        .await
}

async fn permissions(admin: &PgPool, platform: bool, grant: bool) -> Result<()> {
    let (role, permission) = if platform {
        (
            super::business::PLATFORM_ADMIN,
            "platform.dictionaries.delete",
        )
    } else {
        (
            super::fixture::ADMIN_ROLE,
            "organization.dictionaries.delete",
        )
    };
    let id: String = sqlx::query_scalar("SELECT id FROM permissions WHERE name = $1")
        .bind(permission)
        .fetch_one(admin)
        .await?;
    if grant {
        db::assign_permission_to_role(admin, role, &id).await?;
    } else {
        ensure!(
            db::revoke_permission_from_role(admin, role, &id).await?,
            "permission not revoked"
        );
    }
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture, admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let migration =
        include_str!("../../migrations/20261228080000_add_console_dictionary_deletion.sql");
    sqlx::raw_sql(migration).execute(admin).await?;
    sqlx::raw_sql(migration).execute(admin).await?;
    lifecycle(f, admin, false).await?;
    lifecycle(f, admin, true).await?;
    jobs_and_history(f, runtime).await?;
    concurrent_submission(f).await?;
    scoped_and_atomic(f, admin).await?;
    step_up(f).await
}

async fn lifecycle(f: &BusinessFixture, admin: &PgPool, platform: bool) -> Result<()> {
    let base = if platform {
        d::platform()
    } else {
        d::organization(&f.org.organization)
    };
    let browser = if platform {
        &f.platform
    } else {
        &f.org.browser
    };
    let code = "delete_shared";
    let path = format!("{base}/{code}");
    let enabled = d::create(f, browser, &base, &d::body(code), &d::key()).await?;
    http::expect(&enabled, 201, None)?;
    let version = d::etag(&enabled)?;
    let key = d::key();
    let headers = [("idempotency-key", key.as_str()), ("if-match", version)];
    let body = browser
        .write_with_headers(&f.org.router, Method::DELETE, &path, &json!({}), &headers)
        .await?;
    http::expect(&body, 400, Some("validation_failed"))?;
    http::expect(
        &delete(f, browser, &format!("{path}?extra=1"), &headers).await?,
        400,
        Some("validation_failed"),
    )?;
    http::expect(
        &delete(f, browser, &path, &[("idempotency-key", &d::key())]).await?,
        428,
        Some("version_required"),
    )?;
    http::expect(
        &delete(f, browser, &path, &headers).await?,
        409,
        Some("dictionary_enabled"),
    )?;
    let mut disabled: Value = d::body(code);
    disabled["enabled"] = json!(false);
    let updated = d::replace(f, browser, &path, &disabled, version, &d::key()).await?;
    http::expect(&updated, 200, None)?;
    let current = d::etag(&updated)?;
    http::expect(
        &delete(
            f,
            browser,
            &path,
            &[("idempotency-key", &d::key()), ("if-match", version)],
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    let operation = d::key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", current),
    ];
    http::expect(
        &delete(f, &f.member, &path, &headers).await?,
        403,
        Some("permission_denied"),
    )?;
    if !platform {
        http::expect(
            &delete(f, &f.foreign, &path, &headers).await?,
            404,
            Some("not_found"),
        )?;
    }
    permissions(admin, platform, false).await?;
    http::expect(
        &delete(f, browser, &path, &headers).await?,
        403,
        Some("permission_denied"),
    )?;
    permissions(admin, platform, true).await?;
    let (first, replay) = tokio::join!(
        delete(f, browser, &path, &headers),
        delete(f, browser, &path, &headers)
    );
    let (first, replay) = (first?, replay?);
    http::expect(&first, 200, None)?;
    http::expect(&replay, 200, None)?;
    ensure!(
        first.body == json!({"code":code,"deleted":true}) && first.body == replay.body,
        "incorrect deletion or replay"
    );
    http::expect(&d::read(f, browser, &path).await?, 404, Some("not_found"))?;
    let list = d::read(f, browser, &format!("{base}?q={code}")).await?;
    http::expect(&list, 200, None)?;
    ensure!(
        list.body["items"].as_array().is_some_and(Vec::is_empty)
            && list.body["pagination"]["total"] == 0,
        "deleted dictionary remains in list"
    );
    http::expect(
        &d::create(f, browser, &base, &disabled, &d::key()).await?,
        409,
        Some("duplicate_code"),
    )?;
    http::expect(
        &d::replace(f, browser, &path, &disabled, current, &d::key()).await?,
        404,
        Some("not_found"),
    )?;
    verify_records(f, admin, platform, code, &operation).await
}

async fn verify_records(
    f: &BusinessFixture,
    admin: &PgPool,
    platform: bool,
    code: &str,
    operation: &str,
) -> Result<()> {
    let browser = if platform {
        &f.platform
    } else {
        &f.org.browser
    };
    let receipt = d::read(f, browser, &format!("/api/v1/operations/{operation}")).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed" && receipt.body["resource_id"] == code,
        "missing deletion receipt"
    );
    let audit = if platform {
        "/api/v1/platform/audit-events".to_owned()
    } else {
        format!("/api/v1/organizations/{}/audit-events", f.org.organization)
    };
    let audit = d::read(f, browser, &format!("{audit}?operation_id={operation}")).await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == "dictionary.delete"
            && events[0]["target_id"] == code,
        "incorrect deletion audit"
    );
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    if platform {
        let row: (bool, i64, String) = sqlx::query_as("SELECT deleted_at IS NOT NULL, version, name FROM console_platform_dictionaries WHERE code = $1")
            .bind(code).fetch_one(&mut *tx).await?;
        ensure!(
            row == (true, 3, "Example".into()),
            "incorrect platform tombstone"
        );
    } else {
        let row: (bool, i64, String) = sqlx::query_as("SELECT deleted_at IS NOT NULL, version, name FROM console_organization_dictionaries WHERE organization_id = $1 AND code = $2")
            .bind(&f.org.organization).bind(code).fetch_one(&mut *tx).await?;
        ensure!(
            row == (true, 3, "Example".into()),
            "incorrect organization tombstone"
        );
    }
    tx.rollback().await?;
    Ok(())
}

async fn jobs_and_history(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let code = "delete_jobs";
    let base = d::organization(&f.org.organization);
    let version = create_disabled(f, &f.org.browser, &base, code).await?;
    let path = format!("{base}/{code}");
    let first = submit_export(f, code, &version).await?;
    http::expect(&first, 202, None)?;
    let first_id = first.body["id"].as_str().context("missing export ID")?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "worker did not process export"
    );
    let result_path = format!("{}/{first_id}/result", jobs_path(f));
    let (status, _, before) = f
        .org
        .browser
        .get_raw(&f.org.router, &result_path, &[])
        .await?;
    ensure!(
        status.as_u16() == 200 && !before.is_empty(),
        "missing export result"
    );

    let second = submit_export(f, code, &version).await?;
    http::expect(&second, 202, None)?;
    let second_id = second.body["id"].as_str().context("missing export ID")?;
    let operation = d::key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", version.as_str()),
    ];
    http::expect(
        &delete(f, &f.org.browser, &path, &headers).await?,
        409,
        Some("dictionary_in_use"),
    )?;
    // Model an interrupted worker claim to verify that running jobs also block deletion.
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("SELECT set_config('keylo.console_dictionary_worker', 'on', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE console_dictionary_jobs SET status = 'running', attempt_count = 1,
        processing_until = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(second_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    http::expect(
        &delete(
            f,
            &f.org.browser,
            &path,
            &[("idempotency-key", &d::key()), ("if-match", &version)],
        )
        .await?,
        409,
        Some("dictionary_in_use"),
    )?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "worker did not recover export"
    );
    http::expect(
        &delete(
            f,
            &f.org.browser,
            &path,
            &[("idempotency-key", &d::key()), ("if-match", &version)],
        )
        .await?,
        200,
        None,
    )?;
    let (status, _, after) = f
        .org
        .browser
        .get_raw(&f.org.router, &result_path, &[])
        .await?;
    ensure!(
        status.as_u16() == 200 && before == after,
        "completed export changed after deletion"
    );
    let job = d::read(f, &f.org.browser, &format!("{}/{second_id}", jobs_path(f))).await?;
    http::expect(&job, 200, None)?;
    ensure!(
        job.body["status"] == "succeeded",
        "recovered export history was lost"
    );
    http::expect(
        &d::read(f, &f.org.browser, &d::published(&f.org.organization, code)).await?,
        404,
        Some("not_found"),
    )?;
    Ok(())
}

async fn concurrent_submission(f: &BusinessFixture) -> Result<()> {
    let code = "delete_race";
    let base = d::organization(&f.org.organization);
    let version = create_disabled(f, &f.org.browser, &base, code).await?;
    let path = format!("{base}/{code}");
    let key = d::key();
    let headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", version.as_str()),
    ];
    let (submitted, deleted) = tokio::join!(
        submit_export(f, code, &version),
        delete(f, &f.org.browser, &path, &headers)
    );
    let (submitted, deleted) = (submitted?, deleted?);
    match submitted.status.as_u16() {
        202 => http::expect(&deleted, 409, Some("dictionary_in_use"))?,
        404 => http::expect(&deleted, 200, None)?,
        status => anyhow::bail!("unexpected export race status {status}"),
    }
    Ok(())
}

async fn scoped_and_atomic(f: &BusinessFixture, admin: &PgPool) -> Result<()> {
    let code = "delete_scope";
    let org_base = d::organization(&f.org.organization);
    let platform_base = d::platform();
    let version = create_disabled(f, &f.org.browser, &org_base, code).await?;
    create_disabled(f, &f.platform, &platform_base, code).await?;
    let path = format!("{org_base}/{code}");
    let key = d::key();
    let headers = [
        ("idempotency-key", key.as_str()),
        ("if-match", version.as_str()),
    ];
    sqlx::raw_sql("CREATE FUNCTION test_dictionary_delete_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
        CREATE TRIGGER test_dictionary_delete_failure BEFORE INSERT ON console_organization_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_dictionary_delete_failure();")
        .execute(admin).await?;
    http::expect(
        &delete(f, &f.org.browser, &path, &headers).await?,
        503,
        Some("unavailable"),
    )?;
    let current = d::read(f, &f.org.browser, &path).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        d::etag(&current)? == version,
        "failed audit changed dictionary version"
    );
    http::expect(
        &d::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?,
        404,
        Some("not_found"),
    )?;
    sqlx::raw_sql(
        "DROP TRIGGER test_dictionary_delete_failure ON console_organization_audit_events;
        DROP FUNCTION test_dictionary_delete_failure();",
    )
    .execute(admin)
    .await?;
    http::expect(
        &delete(f, &f.org.browser, &path, &headers).await?,
        200,
        None,
    )?;
    http::expect(
        &d::read(f, &f.platform, &format!("{platform_base}/{code}")).await?,
        200,
        None,
    )?;
    Ok(())
}

async fn step_up(f: &BusinessFixture) -> Result<()> {
    let base = d::organization(&f.org.organization);
    let version = create_disabled(f, &f.org.browser, &base, "delete_mfa").await?;
    let path = format!("{base}/delete_mfa");
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let operation = d::key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", version.as_str()),
    ];
    let required = delete(f, &browser, &path, &headers).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing verification proof")?;
    http::expect(
        &delete(
            f,
            &browser,
            &path,
            &[
                ("idempotency-key", &d::key()),
                ("if-match", &version),
                ("x-step-up-proof", proof),
            ],
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let verified_headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", version.as_str()),
        ("x-step-up-proof", proof),
    ];
    http::expect(
        &delete(f, &browser, &path, &verified_headers).await?,
        200,
        None,
    )?;
    http::expect(
        &delete(f, &browser, &path, &verified_headers).await?,
        200,
        None,
    )?;
    Ok(())
}
