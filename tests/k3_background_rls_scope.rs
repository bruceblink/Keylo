//! K3 background task scope acceptance under forced RLS.
//!
//! Startup cleanup and detached audit writers must select an explicit scope
//! on the connection they acquire. This test runs those database boundaries
//! through a NOSUPERUSER/NOBYPASSRLS role and checks rollback cleanup.

use anyhow::Result;
use chrono::Utc;
use keylo::db::{
    cleanup_old_audit_logs, cleanup_old_authorization_audit_logs, create_audit_log,
    create_authorization_audit_log, init_db_pool, run_migrations,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

async fn admin_pool() -> Result<PgPool> {
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let pool = init_db_pool(&database_url).await?;
    run_migrations(&pool).await?;
    Ok(pool)
}

async fn create_fixture_role(pool: &PgPool, role: &str) -> Result<()> {
    let create_role = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(create_role))
        .execute(pool)
        .await?;
    let grants = format!(
        "GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grants))
        .execute(pool)
        .await?;
    Ok(())
}

async fn fixture_pool(database_url: &str, role: &str) -> Result<PgPool> {
    let options = PgConnectOptions::from_str(database_url)?.options([("role", role)]);
    Ok(PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?)
}

async fn drop_fixture_role(pool: &PgPool, role: &str) -> Result<()> {
    let drop_role = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(drop_role))
        .execute(pool)
        .await?;
    Ok(())
}

async fn assert_scope_is_clear(pool: &PgPool) -> Result<()> {
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(pool)
    .await?;
    assert!(
        scope.is_none(),
        "background scope must clear after the task"
    );
    assert!(
        tenant.is_none(),
        "background Tenant setting must clear after the task"
    );
    Ok(())
}

async fn install_delete_failure_trigger(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        DROP TRIGGER IF EXISTS k3_background_cleanup_fail_delete ON audit_logs;
        CREATE OR REPLACE FUNCTION k3_background_cleanup_fail_delete()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            RAISE EXCEPTION 'k3_background_cleanup_forced_failure';
        END;
        $function$;
        CREATE TRIGGER k3_background_cleanup_fail_delete
        BEFORE DELETE ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION k3_background_cleanup_fail_delete();
        "#,
    ))
    .execute(pool)
    .await?;
    Ok(())
}

async fn remove_delete_failure_trigger(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        DROP TRIGGER IF EXISTS k3_background_cleanup_fail_delete ON audit_logs;
        DROP FUNCTION IF EXISTS k3_background_cleanup_fail_delete();
        "#,
    ))
    .execute(pool)
    .await?;
    Ok(())
}

async fn age_audit_row(pool: &PgPool, event_type: &str) -> Result<()> {
    sqlx::query(
        "UPDATE audit_logs
         SET created_at = $2
         WHERE event_type = $1",
    )
    .bind(event_type)
    .bind(Utc::now().naive_utc() - chrono::Duration::days(2))
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn background_tasks_keep_global_scope_and_rollback_cleanly() -> Result<()> {
    let pool = admin_pool().await?;
    let suffix = Uuid::new_v4().simple().to_string();
    let cleanup_event = format!("k3.background.cleanup.{suffix}");
    let cleanup_authorization_detail = format!("k3.background.authorization.{suffix}");

    create_audit_log(&pool, &cleanup_event, None, Some("old background audit")).await?;
    create_authorization_audit_log(
        &pool,
        None,
        "deny",
        Some("k3.background.permission"),
        None,
        Some(&cleanup_authorization_detail),
    )
    .await?;
    age_audit_row(&pool, &cleanup_event).await?;
    sqlx::query(
        "UPDATE authorization_audit_logs
         SET created_at = $2
         WHERE detail = $1",
    )
    .bind(&cleanup_authorization_detail)
    .bind(Utc::now().naive_utc() - chrono::Duration::days(2))
    .execute(&pool)
    .await?;

    let role = format!("k3_background_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await?;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let fixture = fixture_pool(&database_url, &role).await?;

    let deleted_audit = cleanup_old_audit_logs(&fixture, 1).await?;
    let deleted_authorization = cleanup_old_authorization_audit_logs(&fixture, 1).await?;
    assert!(deleted_audit >= 1, "old audit row must be deleted");
    assert!(
        deleted_authorization >= 1,
        "old authorization audit row must be deleted"
    );
    assert_scope_is_clear(&fixture).await?;

    let async_event = format!("k3.background.async.{suffix}");
    let async_pool = fixture.clone();
    let async_event_for_task = async_event.clone();
    tokio::spawn(async move {
        create_audit_log(
            &async_pool,
            &async_event_for_task,
            None,
            Some("detached background audit"),
        )
        .await
    })
    .await??;
    assert_scope_is_clear(&fixture).await?;
    let async_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE event_type = $1")
            .bind(&async_event)
            .fetch_one(&pool)
            .await?;
    assert_eq!(async_count, 1, "detached audit writer must commit one row");

    let rollback_event = format!("k3.background.rollback.{suffix}");
    create_audit_log(&pool, &rollback_event, None, Some("rollback audit")).await?;
    age_audit_row(&pool, &rollback_event).await?;
    install_delete_failure_trigger(&pool).await?;
    let cleanup_error = cleanup_old_audit_logs(&fixture, 1)
        .await
        .expect_err("forced cleanup failure must roll back");
    assert!(cleanup_error
        .to_string()
        .contains("k3_background_cleanup_forced_failure"));
    assert_scope_is_clear(&fixture).await?;
    let rollback_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE event_type = $1")
            .bind(&rollback_event)
            .fetch_one(&pool)
            .await?;
    assert_eq!(
        rollback_count, 1,
        "failed cleanup must leave the row intact"
    );
    remove_delete_failure_trigger(&pool).await?;

    fixture.close().await;
    sqlx::query("DELETE FROM audit_logs WHERE event_type = ANY($1)")
        .bind(vec![cleanup_event, async_event, rollback_event])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM authorization_audit_logs WHERE detail = $1")
        .bind(cleanup_authorization_detail)
        .execute(&pool)
        .await?;
    drop_fixture_role(&pool, &role).await?;
    pool.close().await;
    Ok(())
}
