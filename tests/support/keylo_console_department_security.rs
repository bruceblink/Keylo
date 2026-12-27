//! Check request authentication, transaction rollback and migration repeatability.

use super::{
    departments::{body, create, etag, path, update},
    fixture::OrganizationFixture,
    http::{self, Browser, Reply},
    mfa,
    support::{count, execute_global, key, number_global, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

async fn browser_boundary(f: &OrganizationFixture, id: &str, tag: &str) -> Result<()> {
    let operation = key();
    let path = path(&f.organization, Some(id));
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
                &path,
                &body("ROOT", "Changed", None, 0),
                &[("if-match", tag), ("idempotency-key", &operation), extra],
            )
            .await?;
        http::expect(&reply, 403, Some("permission_denied"))?;
    }
    ensure!(
        count(f, "operations", &operation).await? == 0,
        "rejected request claimed operation"
    );
    Ok(())
}

async fn rollback(f: &OrganizationFixture, id: &str, tag: &str) -> Result<()> {
    execute_global(
        &f.admin,
        "CREATE FUNCTION public.test_reject_department_audit()
        RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF NEW.action = 'department.replace' THEN RAISE EXCEPTION 'test audit failure'; END IF;
        RETURN NEW; END $$",
        &[],
    )
    .await?;
    execute_global(&f.admin, "CREATE TRIGGER test_reject_department_audit BEFORE INSERT
        ON console_organization_audit_events FOR EACH ROW EXECUTE FUNCTION public.test_reject_department_audit()", &[]).await?;
    let operation = key();
    let reply = update(
        f,
        &f.browser,
        id,
        tag,
        &operation,
        &body("ROOT", "Changed", None, 0),
        false,
    )
    .await;
    execute_global(
        &f.admin,
        "DROP TRIGGER test_reject_department_audit ON console_organization_audit_events",
        &[],
    )
    .await?;
    execute_global(
        &f.admin,
        "DROP FUNCTION public.test_reject_department_audit()",
        &[],
    )
    .await?;
    http::expect(&reply?, 503, None)?;
    let current = f
        .browser
        .get(&f.router, &path(&f.organization, Some(id)))
        .await?;
    http::expect(&current, 200, None)?;
    ensure!(
        etag(&current)? == tag
            && count(f, "operations", &operation).await? == 0
            && count(f, "audit", &operation).await? == 0,
        "failed transaction left changes"
    );
    Ok(())
}

async fn verified_create(
    f: &OrganizationFixture,
    browser: &Browser,
    operation: &str,
    input: &Value,
    proof: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &path(&f.organization, None),
            input,
            &[("idempotency-key", operation), ("x-step-up-proof", proof)],
        )
        .await
}

async fn step_up(f: &OrganizationFixture) -> Result<()> {
    let (browser, user, seed) = mfa::sign_in(f).await?;
    let operation = key();
    let input = body("MFA", "Verified", None, 0);
    let required = create(f, &browser, &operation, &input).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(f, "operations", &operation).await? == 0,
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
    let proof = verified.body["proof"].as_str().context("missing proof")?;
    http::expect(
        &browser
            .write_with_headers(
                &f.router,
                Method::POST,
                &path(&f.organization, None),
                &body("MFA", "Different", None, 0),
                &[("idempotency-key", &operation), ("x-step-up-proof", proof)],
            )
            .await?,
        403,
        Some("permission_denied"),
    )?;
    let other_key = key();
    http::expect(
        &verified_create(f, &browser, &other_key, &input, proof).await?,
        403,
        Some("permission_denied"),
    )?;
    ensure!(
        count(f, "operations", &other_key).await? == 0,
        "mismatched key claimed operation"
    );
    let result = verified_create(f, &browser, &operation, &input, proof).await?;
    http::expect(&result, 201, None)?;
    same_result(
        &result,
        &verified_create(f, &browser, &operation, &input, proof).await?,
    )?;
    let next = key();
    http::expect(
        &verified_create(f, &browser, &next, &body("MFA2", "Another", None, 0), proof).await?,
        403,
        Some("permission_denied"),
    )?;
    ensure!(
        count(f, "operations", &next).await? == 0,
        "reused proof claimed operation"
    );
    Ok(())
}

async fn repeat_migration(f: &OrganizationFixture) -> Result<()> {
    let before = number_global(
        &f.admin,
        "SELECT count(*) FROM permissions WHERE name IN
        ('organization.departments.read','organization.departments.write')",
        &[],
    )
    .await?;
    for _ in 0..2 {
        let mut tx = f.admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(include_str!(
            "../../migrations/20261228030000_add_console_departments.sql"
        ))
        .execute(&mut *tx)
        .await?;
        sqlx::raw_sql(include_str!(
            "../../migrations/20261228031000_index_console_department_parent.sql"
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    let index_exists: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.idx_departments_organization_parent_active') IS NOT NULL",
    )
    .fetch_one(&f.admin)
    .await?;
    let after = number_global(
        &f.admin,
        "SELECT count(*) FROM permissions WHERE name IN
        ('organization.departments.read','organization.departments.write')",
        &[],
    )
    .await?;
    ensure!(
        before == 2 && after == before && index_exists,
        "migration duplicated or removed permissions"
    );
    Ok(())
}

pub(super) async fn check(f: &OrganizationFixture) -> Result<()> {
    let root = create(f, &f.browser, &key(), &body("ROOT", "Root", None, 0)).await?;
    http::expect(&root, 201, None)?;
    let id = root.body["id"].as_str().context("missing root ID")?;
    let tag = etag(&root)?;
    browser_boundary(f, id, &tag).await?;
    rollback(f, id, &tag).await?;
    step_up(f).await?;
    repeat_migration(f).await
}
