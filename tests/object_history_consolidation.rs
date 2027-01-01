use anyhow::{Context, Result};
use keylo::db;
use sqlx::PgPool;
use std::borrow::Cow;

const CONSOLIDATION: i64 = 20270101090000;

fn legacy_migrations() -> sqlx::migrate::Migrator {
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.migrations = Cow::Owned(
        migrations
            .iter()
            .filter(|migration| migration.version < CONSOLIDATION)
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
    let name = format!("keylo_history_test_{}", uuid::Uuid::new_v4().simple());
    url.set_path("/postgres");
    let maintenance = url.to_string();
    url.set_path(&format!("/{name}"));
    Ok((maintenance, url.to_string(), name))
}

async fn create_database(maintenance: &PgPool, name: &str) -> Result<()> {
    anyhow::ensure!(
        name.strip_prefix("keylo_history_test_")
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        "invalid temporary database name"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .execute(maintenance)
        .await?;
    Ok(())
}

async fn check_upgrade(pool: &PgPool) -> Result<()> {
    legacy_migrations().run(pool).await?;
    // The same record and object IDs are valid in all three legacy tables.
    for (table, column) in [
        ("role_change_history", "role_id"),
        ("permission_change_history", "permission_id"),
        ("resource_change_history", "resource_id"),
    ] {
        let sql = format!(
            "INSERT INTO {table} (id, {column}, version, actor, change_reason, before_state, after_state, created_at)
             VALUES ('same-id', 'same-object', 7, 'actor', 'reason', '{{\"v\":1}}', '{{\"v\":2}}', '2026-01-01 00:00:00')"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await?;
    }
    db::run_migrations(pool).await?;
    let role = db::get_role_change_history(pool, "same-object", 7)
        .await?
        .context("role history")?;
    let permission = db::get_permission_change_history(pool, "same-object", 7)
        .await?
        .context("permission history")?;
    let resource = db::get_resource_change_history(pool, "same-object", 7)
        .await?
        .context("resource history")?;
    assert_eq!(role.id, permission.id);
    assert_eq!(role.id, resource.id);
    assert_eq!(role.before_state, serde_json::json!({"v": 1}));
    assert_eq!(permission.after_state, serde_json::json!({"v": 2}));
    assert_eq!(resource.change_reason.as_deref(), Some("reason"));
    assert!(
        db::get_resource_change_history_in_scope(pool, None, None, false, "same-object", 7)
            .await?
            .is_none(),
        "orphan resource history is not exposed through scoped reads"
    );

    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    // Re-running the SQL after retirement must preserve all copied rows.
    sqlx::raw_sql(include_str!(
        "../migrations/20270101090000_consolidate_object_change_history.sql"
    ))
    .execute(&mut *tx)
    .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM object_change_history")
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(count, 3);
    let flags: (bool, bool) = sqlx::query_as(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'object_change_history'::regclass",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(flags, (true, true));
    tx.commit().await?;
    check_history_scopes(pool).await?;
    Ok(())
}

async fn check_history_scopes(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::raw_sql(
        "INSERT INTO tenants (id, slug, name) VALUES ('history-tenant-b', 'history-tenant-b', 'Other');
         INSERT INTO organizations (id, slug, name, kind, tenant_id) VALUES
           ('history-org-a', 'history-org-a', 'A', 'customer', 'tenant-default'),
           ('history-org-b', 'history-org-b', 'B', 'customer', 'tenant-default'),
           ('history-org-c', 'history-org-c', 'C', 'customer', 'history-tenant-b');
         INSERT INTO resources (id, tenant_id, organization_id, app, resource_type, code, name) VALUES
           ('history-resource-a', 'tenant-default', 'history-org-a', 'history-test', 'api', 'a', 'A'),
           ('history-resource-b', 'tenant-default', 'history-org-b', 'history-test', 'api', 'b', 'B'),
           ('history-resource-c', 'history-tenant-b', 'history-org-c', 'history-test', 'api', 'c', 'C');
         INSERT INTO object_change_history (object_type, id, object_id, version, before_state, after_state)
           VALUES ('resource', 'a', 'history-resource-a', 1, '{}', '{}'),
                  ('resource', 'b', 'history-resource-b', 1, '{}', '{}'),
                  ('resource', 'c', 'history-resource-c', 1, '{}', '{}');",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let role = format!("keylo_history_rls_{}", uuid::Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
         GRANT \"{role}\" TO CURRENT_USER;
         GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT ON resources, object_change_history TO \"{role}\";
         GRANT UPDATE ON object_change_history TO \"{role}\""
    )))
    .execute(pool)
    .await?;
    let result: Result<()> = async {
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE \"{role}\"")))
            .execute(&mut *tx)
            .await?;
        let none: i64 = sqlx::query_scalar("SELECT count(*) FROM object_change_history")
            .fetch_one(&mut *tx)
            .await?;
        anyhow::ensure!(none == 0, "missing scope must deny all history");
        sqlx::raw_sql(
            "SELECT set_config('keylo.scope', 'tenant', true),
                    set_config('keylo.tenant_id', 'tenant-default', true),
                    set_config('keylo.resource_organization_id', 'history-org-a', true)",
        )
        .execute(&mut *tx)
        .await?;
        let visible: Vec<(String, String)> = sqlx::query_as(
            "SELECT object_type, object_id FROM object_change_history ORDER BY object_type, object_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        anyhow::ensure!(
            visible == vec![("resource".into(), "history-resource-a".into())],
            "only the selected organization resource history is visible"
        );
        let changed = sqlx::query(
            "UPDATE object_change_history SET actor = 'wrong'
             WHERE object_id IN ('history-resource-b', 'history-resource-c', 'same-object')",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        anyhow::ensure!(changed == 0, "other organizations and platform history must remain hidden");
        sqlx::raw_sql("SELECT set_config('keylo.scope', 'global', true)")
            .execute(&mut *tx)
            .await?;
        let global: i64 = sqlx::query_scalar("SELECT count(*) FROM object_change_history")
            .fetch_one(&mut *tx)
            .await?;
        anyhow::ensure!(global == 6, "explicit global scope may inspect all history");
        tx.rollback().await?;
        Ok(())
    }
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE \"{role}\""
    )))
    .execute(pool)
    .await?;
    result
}

async fn run_in_temporary_database(upgrade: bool) -> Result<()> {
    let (maintenance_url, database_url, name) = test_urls()?;
    let maintenance = PgPool::connect(&maintenance_url).await?;
    create_database(&maintenance, &name).await?;
    let result: Result<()> = async {
        let pool = PgPool::connect(&database_url).await?;
        let result = if upgrade {
            check_upgrade(&pool).await
        } else {
            db::run_migrations(&pool).await
        };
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
async fn object_history_preserves_legacy_rows_and_type_identity() -> Result<()> {
    run_in_temporary_database(true).await
}

#[tokio::test]
#[ignore = "requires local PostgreSQL and permission to create a temporary database"]
async fn object_history_installs_on_an_empty_database() -> Result<()> {
    run_in_temporary_database(false).await
}
