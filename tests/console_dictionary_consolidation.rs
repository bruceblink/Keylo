//! Verify dictionary consolidation on a disposable local PostgreSQL database.

use anyhow::{Context, Result};
use keylo::db;
use sqlx::PgPool;
use std::borrow::Cow;

const CONSOLIDATION: i64 = 20270101100000;
const MIGRATION: &str =
    include_str!("../migrations/20270101100000_consolidate_console_dictionaries.sql");

fn legacy_migrations() -> sqlx::migrate::Migrator {
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.migrations = Cow::Owned(
        migrations
            .iter()
            .filter(|m| m.version < CONSOLIDATION)
            .cloned()
            .collect(),
    );
    migrations
}

fn test_urls() -> Result<(String, String, String)> {
    let configured = std::env::var("TEST_DATABASE_URL").context("TEST_DATABASE_URL is required")?;
    let mut url = url::Url::parse(&configured)?;
    anyhow::ensure!(
        matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "consolidation tests require a local PostgreSQL server"
    );
    let name = format!("keylo_dict_test_{}", uuid::Uuid::new_v4().simple());
    url.set_path("/postgres");
    let maintenance = url.to_string();
    url.set_path(&format!("/{name}"));
    Ok((maintenance, url.to_string(), name))
}

async fn seed_legacy(pool: &PgPool) -> Result<()> {
    legacy_migrations().run(pool).await?;
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    // The old deletion migration is repeatable only while its original tables exist.
    let deletion = include_str!("../migrations/20261228080000_add_console_dictionary_deletion.sql");
    sqlx::raw_sql(deletion).execute(&mut *tx).await?;
    sqlx::raw_sql(deletion).execute(&mut *tx).await?;
    sqlx::raw_sql(
        "INSERT INTO tenants (id, slug, name) VALUES ('dict-other-tenant', 'dict-other-tenant', 'Other');
         INSERT INTO organizations (id, slug, name, kind, tenant_id) VALUES
           ('dict-org-a', 'dict-org-a', 'A', 'customer', 'tenant-default'),
           ('dict-org-b', 'dict-org-b', 'B', 'customer', 'tenant-default'),
           ('dict-org-c', 'dict-org-c', 'C', 'customer', 'dict-other-tenant');
         INSERT INTO console_platform_dictionaries (code, name, enabled, is_public, version, deleted_at)
           VALUES ('shared', 'Platform', true, true, 2, NULL),
                  ('deleted', 'Deleted', false, false, 4, '2026-01-01T00:00:00Z');
         INSERT INTO console_platform_dictionary_items (code, position, value, label, enabled, is_public)
           VALUES ('shared', 1, 'two', 'Second', true, false), ('shared', 0, 'one', 'First', true, true);
         INSERT INTO console_organization_dictionaries
           (tenant_id, organization_id, code, name, enabled, is_public, version)
           VALUES ('tenant-default', 'dict-org-a', 'shared', 'A', true, true, 3),
                  ('tenant-default', 'dict-org-b', 'shared', 'B', true, false, 5),
                  ('dict-other-tenant', 'dict-org-c', 'shared', 'C', false, false, 6);
         INSERT INTO console_organization_dictionary_items
           (tenant_id, organization_id, code, position, value, label, enabled, is_public)
           VALUES ('tenant-default', 'dict-org-a', 'shared', 0, 'one', 'A item', true, true),
                  ('tenant-default', 'dict-org-b', 'shared', 0, 'one', 'B item', true, false),
                  ('dict-other-tenant', 'dict-org-c', 'shared', 0, 'one', 'C item', false, false);",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    check_legacy_scopes(pool).await?;
    // A restrictive legacy policy must not hide rows from the migration copy.
    sqlx::raw_sql(
        "CREATE POLICY test_hidden_legacy ON console_organization_dictionaries
         AS RESTRICTIVE USING (false) WITH CHECK (false)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn create_test_role(pool: &PgPool, tables: &str) -> Result<String> {
    let role = format!("keylo_dict_rls_{}", uuid::Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
         GRANT \"{role}\" TO CURRENT_USER;
         GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON {tables} TO \"{role}\""
    )))
    .execute(pool)
    .await?;
    Ok(role)
}

async fn remove_test_role(pool: &PgPool, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE \"{role}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn check_legacy_scopes(pool: &PgPool) -> Result<()> {
    let role = create_test_role(
        pool,
        "console_platform_dictionaries, console_platform_dictionary_items,
         console_organization_dictionaries, console_organization_dictionary_items",
    )
    .await?;
    let result: Result<()> = async {
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE \"{role}\"")))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(
            "SELECT set_config('keylo.scope', 'tenant', true),
                    set_config('keylo.tenant_id', 'tenant-default', true),
                    set_config('keylo.console_organization_id', 'dict-org-a', true)",
        )
        .execute(&mut *tx)
        .await?;
        let platform: i64 =
            sqlx::query_scalar("SELECT count(*) FROM console_platform_dictionaries")
                .fetch_one(&mut *tx)
                .await?;
        let platform_items: i64 =
            sqlx::query_scalar("SELECT count(*) FROM console_platform_dictionary_items")
                .fetch_one(&mut *tx)
                .await?;
        anyhow::ensure!(
            (platform, platform_items) == (0, 0),
            "legacy platform rows must be hidden"
        );
        let organizations: Vec<String> =
            sqlx::query_scalar("SELECT organization_id FROM console_organization_dictionaries")
                .fetch_all(&mut *tx)
                .await?;
        anyhow::ensure!(
            organizations == vec!["dict-org-a"],
            "legacy organization isolation failed"
        );
        let items: Vec<String> =
            sqlx::query_scalar("SELECT label FROM console_organization_dictionary_items")
                .fetch_all(&mut *tx)
                .await?;
        anyhow::ensure!(items == vec!["A item"], "legacy item isolation failed");
        sqlx::raw_sql("SELECT set_config('keylo.scope', 'global', true)")
            .execute(&mut *tx)
            .await?;
        let all: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM console_platform_dictionaries),
                    (SELECT count(*) FROM console_organization_dictionaries)",
        )
        .fetch_one(&mut *tx)
        .await?;
        anyhow::ensure!(
            all == (2, 3),
            "legacy global scope must see all definitions"
        );
        tx.rollback().await?;
        Ok(())
    }
    .await;
    remove_test_role(pool, &role).await?;
    result
}

async fn check_copied(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let definitions: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionaries")
        .fetch_one(&mut *tx)
        .await?;
    let items: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionary_items")
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!((definitions, items), (5, 5));
    let tombstone: (i64, bool) = sqlx::query_as(
        "SELECT version, deleted_at IS NOT NULL FROM console_dictionaries
         WHERE scope_type = 'platform' AND scope_id = '' AND code = 'deleted'",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(tombstone, (4, true));
    let flags: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class WHERE oid IN
         ('console_dictionaries'::regclass, 'console_dictionary_items'::regclass)
         AND relrowsecurity AND relforcerowsecurity",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(flags, 2);
    sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionary_items")
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(after, items);
    tx.commit().await?;
    Ok(())
}

async fn check_scopes(pool: &PgPool) -> Result<()> {
    // Test as a non-bypass role, including when the migration owner is a superuser.
    let role = create_test_role(pool, "console_dictionaries, console_dictionary_items").await?;
    let result: Result<()> = async {
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE \"{role}\"")))
            .execute(&mut *tx)
            .await?;
        let unscoped: i64 = sqlx::query_scalar("SELECT count(*) FROM console_dictionaries")
            .fetch_one(&mut *tx)
            .await?;
        anyhow::ensure!(unscoped == 0, "missing scope must deny definitions");
        sqlx::raw_sql(
            "SELECT set_config('keylo.scope', 'tenant', true),
            set_config('keylo.tenant_id', 'tenant-default', true),
            set_config('keylo.console_organization_id', 'dict-org-a', true)",
        )
        .execute(&mut *tx)
        .await?;
        let visible: Vec<(String, String)> = sqlx::query_as(
            "SELECT scope_id, code FROM console_dictionaries ORDER BY scope_id, code",
        )
        .fetch_all(&mut *tx)
        .await?;
        anyhow::ensure!(
            visible == vec![("dict-org-a".into(), "shared".into())],
            "consolidated organization isolation failed"
        );
        let labels: Vec<String> =
            sqlx::query_scalar("SELECT label FROM console_dictionary_items ORDER BY position")
                .fetch_all(&mut *tx)
                .await?;
        anyhow::ensure!(
            labels == vec!["A item"],
            "consolidated item isolation failed"
        );
        let changed = sqlx::query(
            "UPDATE console_dictionaries SET name = 'wrong' WHERE scope_id = 'dict-org-b'",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        anyhow::ensure!(changed == 0, "cross-organization update must be denied");
        sqlx::raw_sql("SELECT set_config('keylo.scope', 'global', true)")
            .execute(&mut *tx)
            .await?;
        let global: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM console_dictionaries),
                    (SELECT count(*) FROM console_dictionary_items)",
        )
        .fetch_one(&mut *tx)
        .await?;
        anyhow::ensure!(
            global == (5, 5),
            "explicit global scope sees all definitions and items"
        );
        tx.rollback().await?;
        Ok(())
    }
    .await;
    remove_test_role(pool, &role).await?;
    result
}

async fn run_test(upgrade: bool) -> Result<()> {
    let (maintenance_url, database_url, name) = test_urls()?;
    let maintenance = PgPool::connect(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .execute(&maintenance)
        .await?;
    let result: Result<()> = async {
        let pool = PgPool::connect(&database_url).await?;
        let result: Result<()> = async {
            if upgrade {
                seed_legacy(&pool).await?;
            }
            db::run_migrations(&pool).await?;
            if upgrade {
                check_copied(&pool).await?;
                check_scopes(&pool).await?;
            }
            Ok(())
        }
        .await;
        pool.close().await;
        result
    }
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE \"{name}\" WITH (FORCE)"
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    result
}

#[tokio::test]
#[ignore = "requires local PostgreSQL and permission to create a temporary database and role"]
async fn preserves_scoped_dictionaries_and_items_on_upgrade() -> Result<()> {
    run_test(true).await
}

#[tokio::test]
#[ignore = "requires local PostgreSQL and permission to create a temporary database"]
async fn installs_on_an_empty_database() -> Result<()> {
    run_test(false).await
}
