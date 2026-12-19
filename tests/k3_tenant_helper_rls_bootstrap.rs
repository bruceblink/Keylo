//! K3 Tenant helper bootstrap under FORCE RLS.
//!
//! New lookup transactions must select Global before they locate an
//! Organization or membership. Existing Tenant scope must remain in force.

use keylo::db::{
    create_organization, create_user, get_principal_by_ref, init_db_pool, run_migrations,
    set_onboarding_tenant_context, set_public_tenant_context_for_organization,
    set_tenant_context_for_actor, set_tenant_context_for_organization,
    set_tenant_context_for_organization_if_member, set_tenant_context_for_user,
    verify_tenant_membership,
};
use keylo::models::Organization;
use sqlx::{Acquire, PgPool};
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

async fn create_isolated_organization(pool: &PgPool, suffix: &str) -> (String, Organization) {
    let tenant_id = format!("k3-tenant-helper-tenant-{suffix}");
    let organization_id = format!("k3-tenant-helper-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("K3 Tenant helper Tenant")
    .execute(pool)
    .await
    .expect("create Tenant helper Tenant");
    let organization = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("K3 Tenant helper Organization")
    .bind(&tenant_id)
    .fetch_one(pool)
    .await
    .expect("create Tenant helper Organization");
    (tenant_id, organization)
}

async fn create_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(pool)
    .await
    .expect("create Tenant helper non-bypass role");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, UPDATE ON public.organizations, public.tenants,
             public.users, public.principals, public.organization_memberships TO \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("grant Tenant helper lookup privileges");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(pool)
    .await
    .expect("drop Tenant helper role");
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read helper scope");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read helper Tenant");
    assert!(scope.is_none(), "helper scope must clear after commit");
    assert!(tenant.is_none(), "helper Tenant must clear after commit");
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

async fn reset_role(transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>) {
    sqlx::raw_sql(sqlx::AssertSqlSafe("RESET ROLE".to_string()))
        .execute(&mut **transaction)
        .await
        .expect("reset Tenant helper role");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn tenant_helpers_bootstrap_global_before_force_rls_lookups() -> anyhow::Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-tenant-helper-a-{suffix}"),
        "K3 Tenant helper Organization A",
        "customer",
    )
    .await?;
    let (tenant_b, organization_b) = create_isolated_organization(&pool, &suffix).await;
    let tenant_a: String = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(&organization_a.id)
        .fetch_one(&pool)
        .await?;
    let user = create_user(
        &pool,
        &format!("k3-tenant-helper-user-{suffix}"),
        &format!("k3-tenant-helper-user-{suffix}@example.test"),
        None,
    )
    .await?;
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await?
        .expect("Tenant helper principal exists");
    sqlx::query(
        "INSERT INTO organization_memberships
         (organization_id, principal_id, status, management_role)
         VALUES ($1, $2, 'active', 'owner'), ($3, $2, 'pending', 'member')",
    )
    .bind(&organization_a.id)
    .bind(&principal.id)
    .bind(&organization_b.id)
    .execute(&pool)
    .await?;

    let fixture_role = format!("k3_tenant_helper_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &fixture_role).await;
    let mut connection = pool.acquire().await?;

    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await?;
    let verified =
        set_tenant_context_for_organization(&mut transaction, &principal.id, &organization_a.id)
            .await?;
    assert_eq!(verified.as_str(), tenant_a);
    assert!(
        set_public_tenant_context_for_organization(&mut transaction, &organization_b.id)
            .await
            .is_err(),
        "existing Tenant scope must reject a different Organization Tenant"
    );
    reset_role(&mut transaction).await;
    transaction.commit().await?;
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;

    let mut connection = pool.acquire().await?;
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await?;
    assert_eq!(
        set_tenant_context_for_user(&mut transaction, &user.id)
            .await?
            .expect("user Tenant scope")
            .as_str(),
        tenant_a
    );
    reset_role(&mut transaction).await;
    transaction.commit().await?;
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;

    let mut connection = pool.acquire().await?;
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await?;
    assert_eq!(
        set_tenant_context_for_actor(&mut transaction, Some(&principal.id))
            .await?
            .expect("actor Tenant scope")
            .as_str(),
        tenant_a
    );
    assert_eq!(
        set_tenant_context_for_organization_if_member(
            &mut transaction,
            Some(&principal.id),
            &organization_a.id,
        )
        .await?
        .expect("membership Tenant scope")
        .as_str(),
        tenant_a
    );
    reset_role(&mut transaction).await;
    transaction.commit().await?;
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;

    let mut connection = pool.acquire().await?;
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await?;
    assert_eq!(
        verify_tenant_membership(&mut transaction, &principal.id, &tenant_a)
            .await?
            .as_str(),
        tenant_a
    );
    assert_eq!(
        set_onboarding_tenant_context(&mut transaction, &principal.id, &organization_b.id)
            .await?
            .as_str(),
        tenant_b
    );
    reset_role(&mut transaction).await;
    transaction.commit().await?;
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;

    let mut connection = pool.acquire().await?;
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE \"{fixture_role}\"")))
        .execute(&mut *transaction)
        .await?;
    assert!(set_public_tenant_context_for_organization(
        &mut transaction,
        "missing-tenant-helper-organization",
    )
    .await
    .is_err());
    sqlx::query("SELECT set_config('keylo.scope', 'unknown', true)")
        .execute(&mut *transaction)
        .await?;
    assert!(
        set_public_tenant_context_for_organization(&mut transaction, &organization_a.id)
            .await
            .is_err(),
        "unknown scope must fail before an RLS lookup"
    );
    reset_role(&mut transaction).await;
    transaction.commit().await?;
    drop(connection);
    assert_pool_scope_is_clear(&pool).await;

    drop_fixture_role(&pool, &fixture_role).await;
    sqlx::query("DELETE FROM organization_memberships WHERE principal_id = $1")
        .bind(&principal.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(tenant_b)
        .execute(&pool)
        .await?;
    pool.close().await;
    Ok(())
}
