//! K3 background audit-cleanup scope acceptance.
//!
//! Retention cleanup is a platform maintenance task. It must select explicit
//! Global scope before deleting Tenant-scoped audit evidence.

use chrono::Utc;
use keylo::db::{
    cleanup_old_audit_logs, cleanup_old_authorization_audit_logs, create_audit_log,
    create_authorization_audit_log_in_organization, create_user_with_email_verified_as_class,
    delete_user, get_principal_by_ref, init_db_pool, run_migrations,
    upsert_organization_membership,
};
use keylo::models::USER_CLASS_INTERNAL_EMPLOYEE;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn install_global_cleanup_triggers(pool: &PgPool) {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_global_audit_cleanup_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
                RAISE EXCEPTION 'k3_background_cleanup_requires_global_scope';
            END IF;
            RETURN OLD;
        END;
        $function$
        "#,
    )
    .execute(pool)
    .await
    .expect("create audit cleanup trigger function");
    for table in ["audit_logs", "authorization_audit_logs"] {
        let sql = format!(
            "CREATE TRIGGER k3_require_global_cleanup_{table}
             BEFORE DELETE ON {table}
             FOR EACH ROW EXECUTE FUNCTION k3_require_global_audit_cleanup_scope()"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .expect("create audit cleanup trigger");
    }
}

async fn remove_global_cleanup_triggers(pool: &PgPool) {
    for table in ["audit_logs", "authorization_audit_logs"] {
        let sql = format!("DROP TRIGGER IF EXISTS k3_require_global_cleanup_{table} ON {table}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .expect("drop audit cleanup trigger");
    }
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_global_audit_cleanup_scope()")
        .execute(pool)
        .await
        .expect("drop audit cleanup trigger function");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn background_audit_cleanup_selects_global_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-cleanup-user-{suffix}"),
        &format!("k3-cleanup-user-{suffix}@example.test"),
        None,
        false,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await
    .expect("create cleanup actor");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read cleanup actor principal")
        .expect("cleanup actor principal must exist");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create cleanup actor membership");

    let audit_event = format!("k3.background.audit.{suffix}");
    create_audit_log(&pool, &audit_event, Some(&principal.id), Some("old audit"))
        .await
        .expect("create old tenant audit");
    create_authorization_audit_log_in_organization(
        &pool,
        Some("org-internal"),
        Some(&principal.id),
        "deny",
        Some("k3.cleanup.permission"),
        None,
        Some(&format!("old authorization audit {suffix}")),
    )
    .await
    .expect("create old authorization audit");
    sqlx::query(
        "UPDATE audit_logs
         SET created_at = $2
         WHERE event_type = $1",
    )
    .bind(&audit_event)
    .bind(Utc::now().naive_utc() - chrono::Duration::days(2))
    .execute(&pool)
    .await
    .expect("age audit row");
    sqlx::query(
        "UPDATE authorization_audit_logs
         SET created_at = $2
         WHERE detail = $1",
    )
    .bind(format!("old authorization audit {suffix}"))
    .bind(Utc::now().naive_utc() - chrono::Duration::days(2))
    .execute(&pool)
    .await
    .expect("age authorization audit row");

    install_global_cleanup_triggers(&pool).await;
    let deleted_audit = cleanup_old_audit_logs(&pool, 1)
        .await
        .expect("audit cleanup must select Global scope");
    let deleted_authorization = cleanup_old_authorization_audit_logs(&pool, 1)
        .await
        .expect("authorization audit cleanup must select Global scope");
    assert_eq!(deleted_audit, 1);
    assert_eq!(deleted_authorization, 1);
    remove_global_cleanup_triggers(&pool).await;

    delete_user(&pool, &user.id, None)
        .await
        .expect("clean cleanup actor");
    pool.close().await;
}
