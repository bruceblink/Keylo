//! K3 machine principal scope lookup acceptance.
//!
//! The machine management route resolves a Principal's immutable service or
//! device scope before it dispatches a credential operation. The lookup must
//! use an explicit Global locator, narrow to the source Tenant for a live
//! organization row, reject inactive state, and clear transaction-local scope
//! before the pooled connection is reused.

use keylo::db::{
    create_device, create_organization, create_service_client, get_machine_principal_scope,
    get_principal_by_ref, init_db_pool, run_migrations, CreateDeviceParams,
    CreateServiceClientParams,
};
use keylo::models::Organization;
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

async fn create_isolated_organization(pool: &PgPool, suffix: &str) -> Organization {
    let tenant_id = format!("k3-machine-principal-tenant-{suffix}");
    let organization_id = format!("k3-machine-principal-org-b-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("K3 machine principal Tenant B")
    .execute(pool)
    .await
    .expect("create isolated machine principal Tenant");
    sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("K3 machine principal Organization B")
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated machine principal Organization")
}

fn service_params<'a>(
    service_id: &'a str,
    organization_id: Option<&'a str>,
) -> CreateServiceClientParams<'a> {
    CreateServiceClientParams {
        service_id,
        service_secret: "K3-Machine-Principal-Secret-123456",
        name: "K3 machine principal service",
        description: None,
        organization_id,
        allowed_scopes: &[],
        allowed_audiences: &[],
        integration_type: "internal",
        introspection_allowed: false,
        token_ttl_seconds: None,
        owner: None,
        contact: None,
    }
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read machine principal scope");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read machine principal Tenant scope");
    assert!(
        scope.is_none(),
        "machine principal scope must clear after commit"
    );
    assert!(
        tenant.is_none(),
        "machine principal Tenant scope must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn machine_principal_scope_lookup_keeps_global_and_source_tenant_boundaries() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-machine-principal-a-{suffix}"),
        "K3 machine principal Organization A",
        "customer",
    )
    .await
    .expect("create machine principal Organization A");
    let organization_b = create_isolated_organization(&pool, &suffix).await;

    let platform_service_id = format!("k3-machine-principal-service-platform-{suffix}");
    let service_a_id = format!("k3-machine-principal-service-a-{suffix}");
    let service_b_id = format!("k3-machine-principal-service-b-{suffix}");
    create_service_client(&pool, service_params(&platform_service_id, None))
        .await
        .expect("create platform machine service");
    create_service_client(
        &pool,
        service_params(&service_a_id, Some(&organization_a.id)),
    )
    .await
    .expect("create Tenant A machine service");
    create_service_client(
        &pool,
        service_params(&service_b_id, Some(&organization_b.id)),
    )
    .await
    .expect("create Tenant B machine service");

    let platform_device = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &format!("k3-machine-principal-device-platform-{suffix}"),
            display_name: "K3 platform machine device",
            organization_id: None,
        },
    )
    .await
    .expect("create platform machine device");
    let device_a = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &format!("k3-machine-principal-device-a-{suffix}"),
            display_name: "K3 Tenant A machine device",
            organization_id: Some(&organization_a.id),
        },
    )
    .await
    .expect("create Tenant A machine device");
    let device_b = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &format!("k3-machine-principal-device-b-{suffix}"),
            display_name: "K3 Tenant B machine device",
            organization_id: Some(&organization_b.id),
        },
    )
    .await
    .expect("create Tenant B machine device");

    let platform_service_principal = get_principal_by_ref(&pool, "service", &platform_service_id)
        .await
        .expect("read platform service Principal")
        .expect("platform service Principal exists");
    let service_a_principal = get_principal_by_ref(&pool, "service", &service_a_id)
        .await
        .expect("read Tenant A service Principal")
        .expect("Tenant A service Principal exists");
    let service_b_principal = get_principal_by_ref(&pool, "service", &service_b_id)
        .await
        .expect("read Tenant B service Principal")
        .expect("Tenant B service Principal exists");

    let platform_service_scope = get_machine_principal_scope(&pool, &platform_service_principal.id)
        .await
        .expect("read platform service scope")
        .expect("platform service scope exists");
    assert_eq!(platform_service_scope.scope_kind, "platform");
    assert_eq!(platform_service_scope.organization_id, None);
    assert_pool_scope_is_clear(&pool).await;

    let service_a_scope = get_machine_principal_scope(&pool, &service_a_principal.id)
        .await
        .expect("read Tenant A service scope")
        .expect("Tenant A service scope exists");
    assert_eq!(service_a_scope.scope_kind, "organization");
    assert_eq!(
        service_a_scope.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert_ne!(
        service_a_scope.organization_id.as_deref(),
        Some(organization_b.id.as_str())
    );
    assert_pool_scope_is_clear(&pool).await;

    for (principal_id, organization_id, label) in [
        (
            platform_device.principal_id.as_str(),
            None,
            "platform device",
        ),
        (
            device_a.principal_id.as_str(),
            Some(organization_a.id.as_str()),
            "Tenant A device",
        ),
        (
            device_b.principal_id.as_str(),
            Some(organization_b.id.as_str()),
            "Tenant B device",
        ),
    ] {
        let scope = get_machine_principal_scope(&pool, principal_id)
            .await
            .unwrap_or_else(|error| panic!("read {label} scope: {error}"))
            .unwrap_or_else(|| panic!("{label} scope exists"));
        assert_eq!(scope.organization_id.as_deref(), organization_id);
        assert_pool_scope_is_clear(&pool).await;
    }

    sqlx::query("UPDATE service_clients SET active = FALSE WHERE service_id = $1")
        .bind(&service_a_id)
        .execute(&pool)
        .await
        .expect("disable Tenant A service");
    assert!(get_machine_principal_scope(&pool, &service_a_principal.id)
        .await
        .expect("disabled service lookup must complete")
        .is_none());
    assert_pool_scope_is_clear(&pool).await;
    sqlx::query("UPDATE service_clients SET active = TRUE WHERE service_id = $1")
        .bind(&service_a_id)
        .execute(&pool)
        .await
        .expect("restore Tenant A service");

    sqlx::query("UPDATE organizations SET status = 'disabled' WHERE id = $1")
        .bind(&organization_a.id)
        .execute(&pool)
        .await
        .expect("disable Tenant A organization");
    assert!(get_machine_principal_scope(&pool, &service_a_principal.id)
        .await
        .expect("disabled organization lookup must complete")
        .is_none());
    assert_pool_scope_is_clear(&pool).await;
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(&organization_a.id)
        .execute(&pool)
        .await
        .expect("restore Tenant A organization");

    assert!(
        get_machine_principal_scope(&pool, "missing-machine-principal")
            .await
            .expect("unknown machine Principal lookup must complete")
            .is_none()
    );
    assert_pool_scope_is_clear(&pool).await;

    sqlx::query("DELETE FROM service_clients WHERE service_id = ANY($1)")
        .bind(vec![
            platform_service_id.clone(),
            service_a_id.clone(),
            service_b_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean machine principal services");
    sqlx::query("DELETE FROM device_principal_scopes WHERE principal_id = ANY($1)")
        .bind(vec![
            platform_device.principal_id.clone(),
            device_a.principal_id.clone(),
            device_b.principal_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean machine principal device scopes");
    sqlx::query("DELETE FROM principals WHERE id = ANY($1)")
        .bind(vec![
            platform_service_principal.id,
            service_a_principal.id,
            service_b_principal.id,
            platform_device.principal_id,
            device_a.principal_id,
            device_b.principal_id,
        ])
        .execute(&pool)
        .await
        .expect("clean machine principal Principals");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean machine principal organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE 'k3-machine-principal-tenant-%'")
        .execute(&pool)
        .await
        .expect("clean machine principal Tenants");
    pool.close().await;
}
