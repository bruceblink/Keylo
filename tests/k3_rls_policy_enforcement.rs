//! K3 row-level security enforcement acceptance.
//!
//! The test uses a temporary NOSUPERUSER/NOBYPASSRLS role through SET ROLE.
//! Superuser metadata queries only inspect policy installation; all row
//! isolation and CRUD assertions execute as the non-bypass fixture role.

use keylo::db::{init_db_pool, run_migrations};
use sqlx::{Acquire, PgPool};
use uuid::Uuid;

const TENANT_TABLES: &[&str] = &[
    "organizations",
    "resources",
    "oidc_clients",
    "service_clients",
    "device_principal_scopes",
    "machine_credentials",
    "refresh_sessions",
    "sessions",
    "oidc_browser_sessions",
    "audit_logs",
    "authorization_audit_logs",
    "customer_support_access_grants",
    "customer_support_access_grant_operations",
    "customer_support_audit_logs",
];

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

async fn create_fixture_role(pool: &PgPool, role: &str) {
    let role_sql = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await
        .expect("create non-bypass RLS fixture role");

    let mut grant_sql = format!("GRANT USAGE ON SCHEMA public TO \"{role}\";");
    for table in TENANT_TABLES {
        grant_sql.push_str(&format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON public.{table} TO \"{role}\";"
        ));
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_sql))
        .execute(pool)
        .await
        .expect("grant fixture role table privileges");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    let role_sql = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await
        .expect("drop non-bypass RLS fixture role");
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin pool cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read pool scope setting");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read pool tenant setting");
    assert!(scope.is_none(), "scope must clear after transaction commit");
    assert!(
        tenant.is_none(),
        "tenant setting must clear after transaction commit"
    );
    transaction
        .commit()
        .await
        .expect("commit pool cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn rls_policies_enforce_tenant_global_and_default_deny_scopes() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let tenant_a = format!("k3-rls-a-{suffix}");
    let tenant_b = format!("k3-rls-b-{suffix}");
    let organization_a = format!("k3-rls-org-a-{suffix}");
    let organization_b = format!("k3-rls-org-b-{suffix}");
    let organization_global = format!("k3-rls-org-global-{suffix}");
    let fixture_role = format!("k3_rls_enforcement_{}", Uuid::new_v4().simple());

    let flags: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT class.relname, class.relrowsecurity, class.relforcerowsecurity
         FROM pg_class AS class
         INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
         WHERE namespace.nspname = 'public' AND class.relname = ANY($1)
         ORDER BY class.relname",
    )
    .bind(TENANT_TABLES)
    .fetch_all(&pool)
    .await
    .expect("read RLS flags");
    assert_eq!(flags.len(), TENANT_TABLES.len());
    assert!(flags.iter().all(|(_, enabled, forced)| *enabled && *forced));

    let policies: Vec<(String, String)> = sqlx::query_as(
        "SELECT tablename, policyname
         FROM pg_policies
         WHERE schemaname = 'public' AND tablename = ANY($1)
         ORDER BY tablename, policyname",
    )
    .bind(TENANT_TABLES)
    .fetch_all(&pool)
    .await
    .expect("read RLS policies");
    assert_eq!(policies.len(), TENANT_TABLES.len());
    assert!(TENANT_TABLES.iter().all(|table| {
        policies.iter().any(|(policy_table, policy_name)| {
            policy_table == table && policy_name == "keylo_scope_isolation"
        })
    }));

    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active'), ($4, $5, $6, 'active')",
    )
    .bind(&tenant_a)
    .bind(format!("{tenant_a}-slug"))
    .bind("K3 RLS Tenant A")
    .bind(&tenant_b)
    .bind(format!("{tenant_b}-slug"))
    .bind("K3 RLS Tenant B")
    .execute(&pool)
    .await
    .expect("create RLS tenants");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4),
                ($5, $6, $7, 'customer', 'active', $8)",
    )
    .bind(&organization_a)
    .bind(format!("{organization_a}-slug"))
    .bind("K3 RLS Organization A")
    .bind(&tenant_a)
    .bind(&organization_b)
    .bind(format!("{organization_b}-slug"))
    .bind("K3 RLS Organization B")
    .bind(&tenant_b)
    .execute(&pool)
    .await
    .expect("create RLS organizations");

    create_fixture_role(&pool, &fixture_role).await;
    let mut connection = pool
        .acquire()
        .await
        .expect("acquire RLS fixture connection");
    let mut transaction = connection
        .begin()
        .await
        .expect("begin RLS fixture transaction");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await
        .expect("switch to non-bypass RLS role");

    sqlx::query("SELECT set_config('keylo.scope', 'tenant', true)")
        .execute(&mut *transaction)
        .await
        .expect("set Tenant RLS scope");
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(&tenant_a)
        .execute(&mut *transaction)
        .await
        .expect("set Tenant A RLS id");
    let visible: Vec<String> =
        sqlx::query_scalar("SELECT id FROM organizations WHERE id = ANY($1) ORDER BY id")
            .bind(vec![organization_a.clone(), organization_b.clone()])
            .fetch_all(&mut *transaction)
            .await
            .expect("read Tenant A organizations");
    assert_eq!(visible, vec![organization_a.clone()]);
    let updated = sqlx::query(
        "UPDATE organizations SET name = 'K3 RLS Organization A updated' WHERE id = $1",
    )
    .bind(&organization_a)
    .execute(&mut *transaction)
    .await
    .expect("update Tenant A organization");
    assert_eq!(updated.rows_affected(), 1);
    let hidden_update = sqlx::query("UPDATE organizations SET name = 'hidden' WHERE id = $1")
        .bind(&organization_b)
        .execute(&mut *transaction)
        .await
        .expect("Tenant A update of Tenant B must be filtered");
    assert_eq!(hidden_update.rows_affected(), 0);
    let hidden_delete = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization_b)
        .execute(&mut *transaction)
        .await
        .expect("Tenant A delete of Tenant B must be filtered");
    assert_eq!(hidden_delete.rows_affected(), 0);
    sqlx::query("SAVEPOINT denied_tenant_insert")
        .execute(&mut *transaction)
        .await
        .expect("create denied insert savepoint");
    let denied_insert = sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 RLS denied', 'customer', 'active', $3)",
    )
    .bind(format!("k3-rls-denied-{suffix}"))
    .bind(format!("k3-rls-denied-{suffix}-slug"))
    .bind(&tenant_b)
    .execute(&mut *transaction)
    .await;
    assert!(
        denied_insert.is_err(),
        "Tenant A must not insert Tenant B rows"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT denied_tenant_insert")
        .execute(&mut *transaction)
        .await
        .expect("rollback denied insert savepoint");

    sqlx::query("SELECT set_config('keylo.scope', 'global', true)")
        .execute(&mut *transaction)
        .await
        .expect("set Global RLS scope");
    sqlx::query("SELECT set_config('keylo.tenant_id', '', true)")
        .execute(&mut *transaction)
        .await
        .expect("clear Tenant id in Global scope");
    let global_visible: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE id = ANY($1)")
            .bind(vec![organization_a.clone(), organization_b.clone()])
            .fetch_one(&mut *transaction)
            .await
            .expect("read both organizations in Global scope");
    assert_eq!(global_visible, 2);
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 RLS Global', 'customer', 'active', $3)",
    )
    .bind(&organization_global)
    .bind(format!("{organization_global}-slug"))
    .bind(&tenant_b)
    .execute(&mut *transaction)
    .await
    .expect("Global scope may insert a Tenant row");
    let global_delete = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization_global)
        .execute(&mut *transaction)
        .await
        .expect("Global scope may delete a Tenant row");
    assert_eq!(global_delete.rows_affected(), 1);

    sqlx::query("SELECT set_config('keylo.scope', '', true)")
        .execute(&mut *transaction)
        .await
        .expect("clear RLS scope");
    sqlx::query("SELECT set_config('keylo.tenant_id', '', true)")
        .execute(&mut *transaction)
        .await
        .expect("clear RLS Tenant id");
    let no_scope_visible: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE id = ANY($1)")
            .bind(vec![organization_a.clone(), organization_b.clone()])
            .fetch_one(&mut *transaction)
            .await
            .expect("missing scope read must return no rows");
    assert_eq!(no_scope_visible, 0);
    sqlx::query("SELECT set_config('keylo.scope', 'unknown', true)")
        .execute(&mut *transaction)
        .await
        .expect("set unknown RLS scope");
    let unknown_scope_visible: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organizations")
        .fetch_one(&mut *transaction)
        .await
        .expect("unknown scope read must return no rows");
    assert_eq!(unknown_scope_visible, 0);
    sqlx::raw_sql(sqlx::AssertSqlSafe("RESET ROLE".to_string()))
        .execute(&mut *transaction)
        .await
        .expect("reset RLS fixture role");
    transaction
        .commit()
        .await
        .expect("commit RLS fixture transaction");
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;

    drop_fixture_role(&pool, &fixture_role).await;
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a, organization_b])
        .execute(&pool)
        .await
        .expect("clean RLS organizations");
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(vec![tenant_a, tenant_b])
        .execute(&pool)
        .await
        .expect("clean RLS tenants");
    pool.close().await;
}
