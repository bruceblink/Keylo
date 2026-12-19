//! K3 OIDC/service client 请求路径的 Tenant scope 验收。
//!
//! 该测试验证组织管理函数在已核验的 manager context 下设置 Tenant scope，
//! 并拒绝没有活动 manager membership 的跨 Tenant 读取。平台函数使用 Global scope。

use keylo::db::{
    create_oidc_client_as_organization_manager, create_organization, create_service_client,
    create_user, get_oidc_client_in_organization_as_manager, get_principal_by_ref,
    get_service_client_in_organization_as_manager, init_db_pool,
    list_oidc_clients_in_organization_as_manager,
    list_service_clients_in_organization_page_as_manager,
    rotate_oidc_client_secret_as_organization_manager,
    rotate_service_secret_as_organization_manager, run_migrations, set_user_class,
    update_oidc_client_as_organization_manager, update_service_client_as_organization_manager,
    CreateServiceClientParams, UpdateServiceClientParams,
};
use keylo::models::{
    CreateOidcClientRequest, UpdateOidcClientRequest, USER_CLASS_INTERNAL_EMPLOYEE,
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

fn oidc_request(client_id: String, secret: &str) -> CreateOidcClientRequest {
    CreateOidcClientRequest {
        client_id,
        client_secret: Some(secret.to_string()),
        name: "K3 tenant OIDC client".to_string(),
        description: None,
        client_type: "confidential".to_string(),
        redirect_uris: vec!["https://client.example.test/callback".to_string()],
        grant_types: None,
        scopes: None,
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn oidc_and_service_paths_keep_organization_scope_in_one_tenant() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-client-path-{suffix}"),
        "K3 client path organization",
        "customer",
    )
    .await
    .expect("create organization");
    let other_organization = create_organization(
        &pool,
        &format!("k3-client-path-other-{suffix}"),
        "K3 other client path organization",
        "customer",
    )
    .await
    .expect("create second organization");

    let manager = create_user(
        &pool,
        &format!("k3-client-manager-{suffix}"),
        &format!("k3-client-manager-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create manager user");
    set_user_class(
        &pool,
        &manager.id,
        USER_CLASS_INTERNAL_EMPLOYEE,
        Some("k3 client path test"),
    )
    .await
    .expect("classify manager")
    .expect("manager must exist");
    let manager_principal = get_principal_by_ref(&pool, "user", &manager.id)
        .await
        .expect("read manager principal")
        .expect("manager principal must exist");
    keylo::db::upsert_organization_membership(
        &pool,
        &organization.id,
        &manager_principal.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("create manager membership");

    let oidc_id = format!("k3-oidc-path-{suffix}");
    let oidc = create_oidc_client_as_organization_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &oidc_request(oidc_id.clone(), "K3-OIDC-Secret-123456"),
    )
    .await
    .expect("create tenant OIDC client");
    assert_eq!(
        oidc.organization_id.as_deref(),
        Some(organization.id.as_str())
    );
    let listed = list_oidc_clients_in_organization_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
    )
    .await
    .expect("list tenant OIDC clients");
    assert!(listed.iter().any(|client| client.client_id == oidc_id));
    let fetched = get_oidc_client_in_organization_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &oidc_id,
    )
    .await
    .expect("get tenant OIDC client")
    .expect("tenant OIDC client must exist");
    assert_eq!(
        fetched.organization_id.as_deref(),
        Some(organization.id.as_str())
    );
    let updated = update_oidc_client_as_organization_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &oidc_id,
        &UpdateOidcClientRequest {
            name: Some("K3 updated OIDC client".to_string()),
            description: None,
            redirect_uris: None,
            grant_types: None,
            scopes: None,
            active: None,
        },
        Some(&manager.id),
    )
    .await
    .expect("update tenant OIDC client")
    .expect("updated OIDC client must exist");
    assert_eq!(updated.name, "K3 updated OIDC client");

    let service_id = format!("k3-service-path-{suffix}");
    create_service_client(
        &pool,
        CreateServiceClientParams {
            service_id: &service_id,
            service_secret: "K3-Service-Path-Secret-123456",
            name: "K3 tenant service",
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
    .expect("create tenant service client");
    let service = get_service_client_in_organization_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &service_id,
    )
    .await
    .expect("get tenant service client")
    .expect("tenant service must exist");
    assert_eq!(
        service.organization_id.as_deref(),
        Some(organization.id.as_str())
    );
    let (services, has_more) = list_service_clients_in_organization_page_as_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        20,
        0,
    )
    .await
    .expect("list tenant service clients");
    assert!(!has_more);
    assert!(services.iter().any(|item| item.service_id == service_id));

    assert!(list_oidc_clients_in_organization_as_manager(
        &pool,
        &other_organization.id,
        &manager_principal.id,
    )
    .await
    .is_err());
    assert!(get_service_client_in_organization_as_manager(
        &pool,
        &other_organization.id,
        &manager_principal.id,
        &service_id,
    )
    .await
    .is_err());

    let _ = rotate_oidc_client_secret_as_organization_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &oidc_id,
        "K3-OIDC-Rotated-123456",
    )
    .await
    .expect("rotate tenant OIDC secret");
    let _ = update_service_client_as_organization_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        UpdateServiceClientParams {
            service_id: &service_id,
            name: Some("K3 updated service"),
            description: None,
            allowed_scopes: None,
            allowed_audiences: None,
            active: Some(true),
            integration_type: None,
            introspection_allowed: Some(false),
            token_ttl_seconds: None,
            owner: None,
            contact: None,
        },
    )
    .await
    .expect("update tenant service");
    let _ = rotate_service_secret_as_organization_manager(
        &pool,
        &organization.id,
        &manager_principal.id,
        &service_id,
        "K3-Service-Rotated-123456",
    )
    .await
    .expect("rotate tenant service secret");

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
        .bind(&oidc_id)
        .execute(&pool)
        .await
        .expect("clean OIDC client");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&manager.id)
        .execute(&pool)
        .await
        .expect("clean manager user");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization.id)
        .bind(&other_organization.id)
        .execute(&pool)
        .await
        .expect("clean organizations");
    pool.close().await;
}
