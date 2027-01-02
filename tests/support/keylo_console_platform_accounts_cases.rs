//! Verify the read-only directory using real sessions and PostgreSQL rows.

use super::{
    business::{self, BusinessFixture},
    http,
};
use anyhow::{ensure, Context, Result};
use keylo::db;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};

const PATH: &str = "/api/v1/platform/accounts";
const PERMISSION: &str = "keylo-console-platform-accounts-read";
const MIGRATION: &str =
    include_str!("../../migrations/20261227210000_add_console_platform_accounts_read.sql");

async fn read(f: &BusinessFixture, path: &str) -> Result<http::Reply> {
    f.platform.get(&f.org.router, path).await
}

fn query(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs.iter().copied());
    format!("{PATH}?{}", serializer.finish())
}

async fn items(f: &BusinessFixture, path: &str) -> Result<Vec<Value>> {
    let reply = read(f, path).await?;
    http::expect(&reply, 200, None)?;
    reply.body["items"]
        .as_array()
        .cloned()
        .context("missing account items")
}

pub(crate) async fn access(f: &BusinessFixture) -> Result<()> {
    for path in [PATH.to_owned(), format!("{PATH}/{}", f.org.target_user)] {
        http::expect(
            &http::anonymous_get(&f.org.router, &path).await?,
            401,
            Some("unauthenticated"),
        )?;
        for browser in [
            &f.org.browser,
            &f.org.unselected,
            &f.member,
            &f.foreign,
            &f.internal_without_role,
        ] {
            http::expect(
                &browser.get(&f.org.router, &path).await?,
                403,
                Some("permission_denied"),
            )?;
        }
        http::expect(
            &f.platform
                .get_with_headers(
                    &f.org.router,
                    &path,
                    &[("origin", "https://other.example.test")],
                )
                .await?,
            403,
            Some("permission_denied"),
        )?;
    }
    // A previously privileged employee loses access after a class change.
    let (customer, user) = business::actor(
        &f.org,
        "internal_employee",
        None,
        Some(business::PLATFORM_ADMIN),
    )
    .await?;
    let mut tx = global_tx(&f.org.admin).await?;
    sqlx::query("UPDATE users SET user_class = 'external_customer' WHERE id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    http::expect(
        &customer.get(&f.org.router, PATH).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

async fn global_tx(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

async fn account_row(pool: &PgPool, id: &str) -> Result<Value> {
    let mut tx = global_tx(pool).await?;
    let (id, name, class, active): (String, String, String, bool) =
        sqlx::query_as("SELECT id, username, user_class, active FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(
        json!({"id":id, "name":name, "user_class":class, "status":if active {"active"} else {"disabled"}}),
    )
}

async fn check_target(f: &BusinessFixture, expected_status: &str) -> Result<()> {
    let id = &f.org.target_user;
    let expected = account_row(&f.org.admin, id).await?;
    ensure!(
        expected["status"] == expected_status,
        "unexpected account status in database"
    );
    let reply = read(f, &format!("{PATH}/{id}")).await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body == expected,
        "detail differs from the four-field global account"
    );
    let found = items(f, &query(&[("q", id)])).await?;
    ensure!(
        found == vec![expected],
        "exact account ID search differs from detail"
    );
    Ok(())
}

pub(crate) async fn directory(f: &BusinessFixture) -> Result<()> {
    fixture_boundaries(f).await?;
    check_target(f, "active").await?;
    for status in ["suspended", "removed"] {
        db::upsert_organization_membership(
            &f.org.admin,
            &f.org.organization,
            &f.org.target,
            status,
            None,
            None,
        )
        .await?;
        check_target(f, "active").await?;
    }
    set_user_active(&f.org.admin, &f.org.target_user, false).await?;
    check_target(f, "disabled").await?;
    let id = &f.org.target_user;
    let disabled = query(&[
        ("q", id),
        ("status", "disabled"),
        ("user_class", "external_customer"),
    ]);
    ensure!(
        items(f, &disabled).await? == vec![account_row(&f.org.admin, id).await?],
        "combined filters lost disabled account"
    );
    for path in [
        query(&[("q", id), ("status", "active")]),
        query(&[("q", id), ("user_class", "internal_employee")]),
        query(&[("q", id), ("user_class", "individual")]),
    ] {
        ensure!(
            items(f, &path).await?.is_empty(),
            "filters did not intersect"
        );
    }
    set_user_active(&f.org.admin, id, true).await?;
    search_and_pagination(f).await
}

async fn fixture_boundaries(f: &BusinessFixture) -> Result<()> {
    let platform = read(f, &format!("{PATH}/{}", f.platform_user)).await?;
    http::expect(&platform, 200, None)?;
    ensure!(
        platform.body["user_class"] == "internal_employee",
        "platform class changed"
    );
    for principal in [&f.org.actor, &f.org.disabled, &f.org.foreign_member] {
        let mut tx = global_tx(&f.org.admin).await?;
        let user: String = sqlx::query_scalar(
            "SELECT ref_id FROM principals WHERE id = $1 AND principal_type = 'user'",
        )
        .bind(principal)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let account = read(f, &format!("{PATH}/{user}")).await?;
        http::expect(&account, 200, None)?;
        ensure!(
            account.body == account_row(&f.org.admin, &user).await?,
            "global account differs from its user row"
        );
    }
    for path in [
        f.org.members_path(),
        f.org.roles_path(),
        f.org.member_roles_path(),
    ] {
        http::expect(&f.org.browser.get(&f.org.router, &path).await?, 200, None)?;
    }
    http::expect(
        &read(f, &format!("{PATH}?organization_id={}", f.org.same_tenant)).await?,
        400,
        Some("validation_failed"),
    )
}

async fn set_user_active(pool: &PgPool, id: &str, active: bool) -> Result<()> {
    let mut tx = global_tx(pool).await?;
    let result = sqlx::query("UPDATE users SET active = $2 WHERE id = $1")
        .bind(id)
        .bind(active)
        .execute(&mut *tx)
        .await?;
    ensure!(result.rows_affected() == 1, "account update did not match");
    tx.commit().await?;
    Ok(())
}

async fn search_and_pagination(f: &BusinessFixture) -> Result<()> {
    let mut tx = global_tx(&f.org.admin).await?;
    let name = "Literal%_Case-Account";
    let changed = sqlx::query("UPDATE users SET username = $2 WHERE id = $1")
        .bind(&f.org.target_user)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    ensure!(
        changed.rows_affected() == 1,
        "search account update did not match"
    );
    let expected: Vec<(String, String)> =
        sqlx::query_as("SELECT id, username FROM users ORDER BY username, id")
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    let found = items(f, &query(&[("q", "  lItErAl%_cAsE  ")])).await?;
    ensure!(
        found == vec![account_row(&f.org.admin, &f.org.target_user).await?],
        "search is not a trimmed literal case-insensitive substring"
    );
    ensure!(
        items(f, &query(&[("q", "%")])).await?
            == vec![account_row(&f.org.admin, &f.org.target_user).await?],
        "percent search must match only literal percent characters"
    );
    ensure!(
        items(f, &query(&[("q", "%_missing")])).await?.is_empty(),
        "search treated wildcards as patterns"
    );
    let total = expected.len();
    let mut actual = Vec::new();
    for page in 1..=total.div_ceil(2) {
        let reply = read(f, &format!("{PATH}?page={page}&page_size=2")).await?;
        http::expect(&reply, 200, None)?;
        ensure!(
            reply.body["pagination"]
                == json!({"page":page,"page_size":2,"total":total,"total_pages":total.div_ceil(2)}),
            "incorrect pagination metadata"
        );
        let entries = reply.body["items"]
            .as_array()
            .context("missing page items")?;
        for entry in entries {
            let id = entry["id"].as_str().context("missing account ID")?;
            ensure!(
                *entry == account_row(&f.org.admin, id).await?,
                "list has unexpected account fields or values"
            );
            actual.push((
                id.to_owned(),
                entry["name"].as_str().context("missing name")?.to_owned(),
            ));
        }
    }
    ensure!(
        actual == expected,
        "directory ordering or page boundaries differ from PostgreSQL"
    );
    ensure!(
        items(f, &format!("{PATH}?page=1000000&page_size=100"))
            .await?
            .is_empty(),
        "out-of-range page should be empty"
    );
    Ok(())
}

pub(crate) async fn queries(f: &BusinessFixture) -> Result<()> {
    for invalid in [
        "q=",
        "q=%20%20",
        "q=a%00b",
        "q=a%0Ab",
        "q=a&q=b",
        "status=active&status=disabled",
        "status=unknown",
        "user_class=admin",
        "page=0",
        "page_size=101",
        "page=2&page=1",
        "unknown=1",
    ] {
        http::expect(
            &read(f, &format!("{PATH}?{invalid}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    http::expect(
        &read(f, &query(&[("q", &"界".repeat(129))])).await?,
        400,
        Some("validation_failed"),
    )?;
    http::expect(
        &read(f, &query(&[("q", &"界".repeat(128))])).await?,
        200,
        None,
    )?;
    http::expect(
        &read(f, &format!("{PATH}/missing-account")).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &read(f, &format!("{PATH}/{}?q=x", f.org.target_user)).await?,
        400,
        Some("validation_failed"),
    )?;
    http::expect(
        &read(f, &format!("{PATH}/user%00id")).await?,
        400,
        Some("validation_failed"),
    )
}

pub(crate) async fn permissions(f: &BusinessFixture) -> Result<()> {
    let role = business::PLATFORM_ADMIN;
    ensure!(
        db::revoke_permission_from_role(&f.org.admin, role, PERMISSION).await?,
        "platform account permission was not assigned"
    );
    for path in [PATH.to_owned(), format!("{PATH}/{}", f.org.target_user)] {
        http::expect(&read(f, &path).await?, 403, Some("permission_denied"))?;
    }
    // The separate audit permission must survive the account permission change.
    http::expect(&read(f, "/api/v1/platform/audit-events").await?, 200, None)?;
    db::assign_permission_to_role(&f.org.admin, role, PERMISSION).await?;
    http::expect(&read(f, PATH).await?, 200, None)?;
    check_target(f, "active").await
}

async fn apply_migration(pool: &PgPool) -> Result<()> {
    let mut tx = global_tx(pool).await?;
    sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_permissions WHERE role_id = $1 AND permission_id = $2",
    )
    .bind(business::PLATFORM_ADMIN)
    .bind(PERMISSION)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        count == 1,
        "migration did not create exactly one permission binding"
    );
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn migration(pool: &PgPool) -> Result<()> {
    // Simulate interruption after the permission row was inserted.
    ensure!(
        db::revoke_permission_from_role(pool, business::PLATFORM_ADMIN, PERMISSION).await?,
        "initial permission binding missing"
    );
    apply_migration(pool).await?;
    let mut tx = global_tx(pool).await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2")
        .bind(business::PLATFORM_ADMIN)
        .bind(PERMISSION)
        .execute(&mut *tx)
        .await?;
    let deleted = sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(PERMISSION)
        .execute(&mut *tx)
        .await?;
    ensure!(deleted.rows_affected() == 1, "permission row missing");
    tx.commit().await?;
    // Simulate a clean start, then rerun the completed migration.
    apply_migration(pool).await?;
    apply_migration(pool).await
}
