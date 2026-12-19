//! K3 service-client legacy pool scope acceptance.
//!
//! Service token metadata uses explicit Global scope before authentication,
//! while an organization lookup uses the organization Tenant as its source.

use keylo::db::{
    create_organization, create_service_client, get_service_client,
    get_service_client_in_organization, get_service_client_scope, init_db_pool, run_migrations,
    service_client_is_active, CreateServiceClientParams,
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

fn service_params<'a>(
    service_id: &'a str,
    organization_id: Option<&'a str>,
) -> CreateServiceClientParams<'a> {
    CreateServiceClientParams {
        service_id,
        service_secret: "K3-Service-Legacy-Secret-123456",
        name: "K3 service legacy scope",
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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn service_client_legacy_reads_keep_global_and_tenant_boundaries() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("k3-service-legacy-a-{suffix}"),
        "K3 service legacy A",
        "customer",
    )
    .await
    .expect("create service organization A");
    let organization_b = create_organization(
        &pool,
        &format!("k3-service-legacy-b-{suffix}"),
        "K3 service legacy B",
        "customer",
    )
    .await
    .expect("create service organization B");

    let platform_id = format!("k3-service-platform-{suffix}");
    let service_a_id = format!("k3-service-a-{suffix}");
    let service_b_id = format!("k3-service-b-{suffix}");
    create_service_client(&pool, service_params(&platform_id, None))
        .await
        .expect("create platform service client");
    create_service_client(
        &pool,
        service_params(&service_a_id, Some(&organization_a.id)),
    )
    .await
    .expect("create organization A service client");
    create_service_client(
        &pool,
        service_params(&service_b_id, Some(&organization_b.id)),
    )
    .await
    .expect("create organization B service client");

    let platform_scope = get_service_client_scope(&pool, &platform_id)
        .await
        .expect("read platform service scope")
        .expect("platform scope must exist");
    assert_eq!(platform_scope.scope_kind, "platform");
    assert_eq!(platform_scope.organization_id, None);

    let tenant_scope = get_service_client_scope(&pool, &service_a_id)
        .await
        .expect("read organization service scope")
        .expect("organization scope must exist");
    assert_eq!(tenant_scope.scope_kind, "organization");
    assert_eq!(
        tenant_scope.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );

    let service = get_service_client(&pool, &service_a_id)
        .await
        .expect("read service metadata in Global scope")
        .expect("service metadata must exist");
    assert_eq!(
        service.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert!(service_client_is_active(&pool, &service_a_id)
        .await
        .expect("read service active state in Global scope"));

    let visible_a = get_service_client_in_organization(&pool, &organization_a.id, &service_a_id)
        .await
        .expect("read service in its Tenant scope")
        .expect("service must be visible in its organization");
    assert_eq!(
        visible_a.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert!(
        get_service_client_in_organization(&pool, &organization_b.id, &service_a_id)
            .await
            .expect("cross-Tenant lookup must complete")
            .is_none()
    );
    let visible_b = get_service_client_in_organization(&pool, &organization_b.id, &service_b_id)
        .await
        .expect("read second service in its Tenant scope")
        .expect("second service must be visible in its organization");
    assert_eq!(
        visible_b.organization_id.as_deref(),
        Some(organization_b.id.as_str())
    );

    sqlx::query("DELETE FROM service_clients WHERE service_id = ANY($1)")
        .bind(vec![
            platform_id.clone(),
            service_a_id.clone(),
            service_b_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean service clients");
    sqlx::query(
        "DELETE FROM principals
         WHERE principal_type = 'service' AND ref_id = ANY($1)",
    )
    .bind(vec![platform_id, service_a_id, service_b_id])
    .execute(&pool)
    .await
    .expect("clean service principals");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await
        .expect("clean service organizations");
    pool.close().await;
}
