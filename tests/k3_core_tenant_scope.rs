//! K3 core object Tenant scope migration 验收。
//!
//! 本切片只覆盖 resources、oidc_clients 和 service_clients。
//! 它不启用 RLS，也不覆盖后续的事务 Tenant context。

use keylo::db::{
    create_organization, create_resource, create_service_client, init_db_pool, run_migrations,
    CreateResourceParams, CreateServiceClientParams,
};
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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn core_organization_objects_use_matching_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-core-org-{suffix}"),
        "K3 Core Tenant Organization",
        "customer",
    )
    .await
    .expect("create Tenant organization");
    let resource = create_resource(
        &pool,
        CreateResourceParams {
            app: "k3-core",
            resource_type: "menu",
            code: &format!("tenant-menu-{suffix}"),
            name: "K3 Tenant Menu",
            parent_id: None,
            display_order: 1,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("create platform resource");
    let scoped_resource = keylo::db::create_resource_in_organization(
        &pool,
        Some(&organization.id),
        CreateResourceParams {
            app: "k3-core",
            resource_type: "menu",
            code: &format!("tenant-scoped-menu-{suffix}"),
            name: "K3 Tenant Scoped Menu",
            parent_id: None,
            display_order: 2,
            description: None,
            metadata: None,
            permission_ids: &[],
        },
    )
    .await
    .expect("create organization resource");

    let platform_tenant: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM resources WHERE id = $1")
            .bind(&resource.id)
            .fetch_one(&pool)
            .await
            .expect("read platform resource Tenant scope");
    assert!(platform_tenant.is_none());
    let resource_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM resources WHERE id = $1")
            .bind(&scoped_resource.id)
            .fetch_one(&pool)
            .await
            .expect("read scoped resource Tenant scope");
    assert_eq!(resource_tenant, "tenant-default");

    let oidc_client_id = format!("k3-oidc-{suffix}");
    sqlx::query(
        "INSERT INTO oidc_clients
            (id, client_id, name, client_type, redirect_uris, scope_kind, organization_id)
         VALUES ($1, $2, 'K3 OIDC', 'public', ARRAY['https://example.test/callback'], 'organization', $3)",
    )
    .bind(format!("k3-oidc-row-{suffix}"))
    .bind(&oidc_client_id)
    .bind(&organization.id)
    .execute(&pool)
    .await
    .expect("create organization OIDC client");
    let oidc_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM oidc_clients WHERE client_id = $1")
            .bind(&oidc_client_id)
            .fetch_one(&pool)
            .await
            .expect("read OIDC Tenant scope");
    assert_eq!(oidc_tenant, "tenant-default");

    let service_id = format!("k3-service-{suffix}");
    create_service_client(
        &pool,
        CreateServiceClientParams {
            service_id: &service_id,
            service_secret: "K3-Service-Secret#42",
            name: "K3 Tenant Service",
            description: None,
            organization_id: Some(&organization.id),
            allowed_scopes: &[],
            allowed_audiences: &[],
            integration_type: "internal",
            introspection_allowed: false,
            token_ttl_seconds: None,
            owner: None,
            contact: None,
        },
    )
    .await
    .expect("create organization service client");
    let service_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM service_clients WHERE service_id = $1")
            .bind(&service_id)
            .fetch_one(&pool)
            .await
            .expect("read service Tenant scope");
    assert_eq!(service_tenant, "tenant-default");

    // Directly assigning a different Tenant cannot bypass the organization
    // boundary enforced by the trigger and composite foreign key.
    let mismatch = sqlx::query("UPDATE resources SET tenant_id = 'tenant-mismatch' WHERE id = $1")
        .bind(&scoped_resource.id)
        .execute(&pool)
        .await;
    assert!(mismatch.is_err());

    sqlx::query("DELETE FROM service_clients WHERE service_id = $1")
        .bind(&service_id)
        .execute(&pool)
        .await
        .expect("clean service client");
    sqlx::query("DELETE FROM principals WHERE ref_id = $1 AND principal_type = 'service'")
        .bind(&service_id)
        .execute(&pool)
        .await
        .expect("clean service principal");
    sqlx::query("DELETE FROM oidc_clients WHERE client_id = $1")
        .bind(&oidc_client_id)
        .execute(&pool)
        .await
        .expect("clean OIDC client");
    sqlx::query("DELETE FROM resources WHERE id IN ($1, $2)")
        .bind(&resource.id)
        .bind(&scoped_resource.id)
        .execute(&pool)
        .await
        .expect("clean resources");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization.id)
        .execute(&pool)
        .await
        .expect("clean organization");
    pool.close().await;
}
