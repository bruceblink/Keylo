//! Check database isolation, inherited permissions and atomic business writes.

use super::{
    business::{self, BusinessFixture},
    dictionary_http as d, http,
};
use anyhow::{ensure, Context, Result};
use keylo::db;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn same_tenant_isolation(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let selection = f
        .org
        .unselected
        .write(
            &f.org.router,
            axum::http::Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.org.same_tenant}),
        )
        .await?;
    http::expect(&selection, 200, None)?;
    let browser = http::Browser::from_reply(&selection)?;
    let path = d::organization(&f.org.same_tenant);
    http::expect(
        &d::create(f, &browser, &path, &d::body("shared"), &d::key()).await?,
        201,
        None,
    )?;
    http::expect(
        &d::read(f, &f.org.browser, &format!("{path}/shared")).await?,
        404,
        Some("not_found"),
    )?;
    let mut tx = runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.organization)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_dictionaries WHERE scope_type = 'organization'",
    )
    .fetch_one(&mut *tx)
    .await?;
    let platform_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_dictionaries WHERE scope_type = 'platform'",
    )
    .fetch_one(&mut *tx)
    .await?;
    let other = sqlx::query(
        "UPDATE console_dictionaries SET enabled = false WHERE scope_type = 'organization' AND scope_id = $1",
    )
    .bind(&f.org.same_tenant)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    ensure!(
        count == 1 && platform_count == 0 && other == 0,
        "dictionary RLS exposed another scope"
    );
    tx.rollback().await?;
    Ok(())
}

pub(crate) async fn inherited_permissions(f: &BusinessFixture) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope)
        VALUES ('business-test-child', 'business_test_child', 'user', FALSE, 'platform')",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO role_inheritances (parent_role_id, child_role_id) VALUES ($1, 'business-test-child')")
        .bind(business::PLATFORM_ADMIN).execute(&mut *tx).await?;
    tx.commit().await?;
    let (browser, user) = business::actor(
        &f.org,
        "internal_employee",
        None,
        Some("business-test-child"),
    )
    .await?;
    let session = d::read(f, &browser, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    let permissions = session.body["platform_permissions"]
        .as_array()
        .context("missing platform permissions")?;
    ensure!(
        permissions
            .iter()
            .any(|p| p == "platform.dictionaries.read"),
        "inherited permission missing"
    );
    http::expect(&d::read(f, &browser, &d::platform()).await?, 200, None)?;
    let receipt = d::key();
    http::expect(
        &d::create(f, &browser, &d::platform(), &d::body("inherited"), &receipt).await?,
        201,
        None,
    )?;
    http::expect(
        &d::read(f, &f.platform, &format!("/api/v1/operations/{receipt}")).await?,
        404,
        Some("not_found"),
    )?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM role_inheritances WHERE child_role_id = 'business-test-child'")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    http::expect(
        &d::read(f, &browser, &d::platform()).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &d::read(f, &browser, &format!("/api/v1/operations/{receipt}")).await?,
        403,
        Some("permission_denied"),
    )?;
    db::revoke_role_from_user(&f.org.admin, &user, "business-test-child").await?;
    Ok(())
}

pub(crate) async fn atomicity(f: &BusinessFixture) -> Result<()> {
    let key = d::key();
    sqlx::raw_sql(
        "CREATE FUNCTION test_dictionary_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
        CREATE TRIGGER test_dictionary_audit_failure BEFORE INSERT ON console_platform_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_dictionary_audit_failure();",
    )
    .execute(&f.org.admin)
    .await?;
    let failed = d::create(f, &f.platform, &d::platform(), &d::body("atomic"), &key).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_organization_operations WHERE operation_id = $1",
    )
    .bind(&key)
    .fetch_one(&mut *tx)
    .await?;
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_dictionaries WHERE scope_type = 'platform' AND scope_id = '' AND code = 'atomic'",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.rollback().await?;
    ensure!(
        count == 0 && rows == 0,
        "failed audit left a partial dictionary operation"
    );
    sqlx::raw_sql(
        "DROP TRIGGER test_dictionary_audit_failure ON console_platform_audit_events;
        DROP FUNCTION test_dictionary_audit_failure();",
    )
    .execute(&f.org.admin)
    .await?;
    let path = d::platform();
    let body = d::body("atomic");
    let (first, second) = tokio::join!(
        d::create(f, &f.platform, &path, &body, &key),
        d::create(f, &f.platform, &path, &body, &key)
    );
    let (first, second) = (first?, second?);
    http::expect(&first, 201, None)?;
    d::expect_replay(&first, &second)?;
    let audit = d::read(
        f,
        &f.platform,
        &format!("/api/v1/platform/audit-events?operation_id={key}"),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing platform audit events")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == "dictionary.create"
            && events[0]["target_type"] == "dictionary"
            && events[0]["target_id"] == "atomic"
            && events[0]["result"] == "success",
        "incorrect dictionary audit"
    );
    Ok(())
}

pub(crate) async fn organization_revocation(f: &BusinessFixture) -> Result<()> {
    let path = d::organization(&f.org.organization);
    let key = d::key();
    http::expect(
        &d::create(f, &f.org.browser, &path, &d::body("revocation"), &key).await?,
        201,
        None,
    )?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.org.organization).bind(&f.org.actor).bind(super::fixture::ADMIN_ROLE)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    http::expect(
        &d::read(f, &f.org.browser, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &d::create(
            f,
            &f.org.browser,
            &path,
            &d::body("after_revocation"),
            &d::key(),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &d::read(f, &f.org.browser, &format!("/api/v1/operations/{key}")).await?,
        403,
        Some("permission_denied"),
    )?;
    let published = d::read(
        f,
        &f.member,
        &d::published(&f.org.organization, "revocation"),
    )
    .await?;
    http::expect(&published, 200, None)?;
    Ok(())
}
