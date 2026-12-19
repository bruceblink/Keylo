//! K3 audit read scope acceptance.
//!
//! Platform audit administration must select explicit Global scope before it
//! reads Tenant and NULL audit rows. A non-bypass fixture verifies that a
//! missing scope is denied and a Tenant scope sees only its own rows.

use keylo::db::{
    create_user, get_principal_by_ref, get_recent_audit_logs, init_db_pool, list_audit_log_export,
    list_audit_logs_page, run_migrations, set_tenant_context_for_organization,
    upsert_organization_membership,
};
use sqlx::{Acquire, PgPool};
use uuid::Uuid;

const TENANT_TABLE: &str = "audit_logs";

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

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read audit scope setting");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read audit Tenant setting");
    assert!(scope.is_none(), "audit scope must clear after commit");
    assert!(
        tenant.is_none(),
        "audit Tenant setting must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

async fn create_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(pool)
    .await
    .expect("create audit RLS fixture role");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA public TO \"{role}\"; GRANT SELECT ON public.{TENANT_TABLE} TO \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("grant audit RLS fixture role read access");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(pool)
    .await
    .expect("drop audit RLS fixture role");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn audit_read_legacy_pool_paths_select_global_scope() -> anyhow::Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let tenant_id = format!("k3-audit-read-tenant-{suffix}");
    let tenant_event = format!("k3.audit.tenant.{suffix}");
    let platform_event = format!("k3.audit.platform.{suffix}");
    let tenant_audit_id = format!("k3-audit-tenant-{suffix}");
    let platform_audit_id = format!("k3-audit-platform-{suffix}");
    let organization_id = format!("k3-audit-read-org-{suffix}");

    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("K3 audit read Tenant")
    .execute(&pool)
    .await
    .expect("create audit read Tenant");

    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("K3 audit read Organization")
    .bind(&tenant_id)
    .execute(&pool)
    .await
    .expect("create audit read Organization");
    let user = create_user(
        &pool,
        &format!("k3-audit-read-user-{suffix}"),
        &format!("k3-audit-read-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create audit read user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read audit read principal")
        .expect("audit read principal exists");
    upsert_organization_membership(&pool, &organization_id, &principal.id, "active", None, None)
        .await
        .expect("activate audit read membership");

    let mut insert_transaction = pool.begin().await.expect("begin audit insert transaction");
    set_tenant_context_for_organization(&mut insert_transaction, &principal.id, &organization_id)
        .await
        .expect("select audit Tenant scope for tenant fixture");
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail, tenant_id)
         VALUES ($1, $2, $3, $4, $5), ($6, $7, NULL, $8, NULL)",
    )
    .bind(&tenant_audit_id)
    .bind(&tenant_event)
    .bind(&principal.id)
    .bind("tenant audit fixture")
    .bind(&tenant_id)
    .bind(&platform_audit_id)
    .bind(&platform_event)
    .bind("platform audit fixture")
    .execute(&mut *insert_transaction)
    .await
    .expect("insert audit fixtures");
    insert_transaction
        .commit()
        .await
        .expect("commit audit fixtures");

    let recent = get_recent_audit_logs(&pool, 20).await?;
    assert!(recent
        .iter()
        .any(|(event_type, _, _, _)| event_type == &tenant_event));
    assert!(recent
        .iter()
        .any(|(event_type, _, _, _)| event_type == &platform_event));
    assert_pool_scope_is_clear(&pool).await;

    let (page, has_more) = list_audit_logs_page(&pool, 20, 0).await?;
    assert!(!has_more);
    assert!(page
        .iter()
        .any(|(event_type, _, _, _)| event_type == &tenant_event));
    assert_pool_scope_is_clear(&pool).await;

    let exported = list_audit_log_export(&pool, 20, Some(&tenant_event), None).await?;
    assert_eq!(exported.entries.len(), 1);
    assert_eq!(exported.entries[0].id, tenant_audit_id);
    assert!(exported.next_cursor.is_none());
    assert_pool_scope_is_clear(&pool).await;

    let fixture_role = format!("k3_audit_read_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &fixture_role).await;
    let mut connection = pool.acquire().await.expect("acquire audit RLS connection");
    let mut transaction = connection
        .begin()
        .await
        .expect("begin audit RLS transaction");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await
        .expect("switch to audit RLS fixture role");
    let missing_scope_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&mut *transaction)
        .await
        .expect("read audit logs without scope");
    assert_eq!(missing_scope_count, 0);
    sqlx::query("SELECT set_config('keylo.scope', 'tenant', true)")
        .execute(&mut *transaction)
        .await
        .expect("set audit Tenant scope");
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(&tenant_id)
        .execute(&mut *transaction)
        .await
        .expect("set audit Tenant id");
    let tenant_scope_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&mut *transaction)
        .await
        .expect("read audit logs in Tenant scope");
    assert_eq!(tenant_scope_count, 1);
    sqlx::raw_sql(sqlx::AssertSqlSafe("RESET ROLE".to_string()))
        .execute(&mut *transaction)
        .await
        .expect("reset audit RLS fixture role");
    transaction
        .commit()
        .await
        .expect("commit audit RLS transaction");
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;
    drop_fixture_role(&pool, &fixture_role).await;

    sqlx::query("DELETE FROM audit_logs WHERE id = ANY($1)")
        .bind(vec![tenant_audit_id, platform_audit_id])
        .execute(&pool)
        .await
        .expect("clean audit fixtures");
    sqlx::query("DELETE FROM organization_memberships WHERE principal_id = $1")
        .bind(&principal.id)
        .execute(&pool)
        .await
        .expect("clean audit read membership");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean audit read user");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization_id)
        .execute(&pool)
        .await
        .expect("clean audit read Organization");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&tenant_id)
        .execute(&pool)
        .await
        .expect("clean audit Tenant");
    pool.close().await;
    Ok(())
}
