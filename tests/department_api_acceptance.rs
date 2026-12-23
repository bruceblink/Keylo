//! Enterprise department API acceptance against a fresh PostgreSQL 17 database.
//!
//! The ignored tests use the real database router. They cover migration
//! reruns, hierarchy constraints, organization-manager authorization, and the
//! platform-admin 403/404 boundaries.

use axum_test::TestServer;
use keylo::{
    config::Config,
    db::{
        create_department_for_platform, create_organization, create_user, get_principal_by_ref,
        init_db_pool, run_migrations, update_department_for_platform,
        upsert_organization_membership,
    },
    startup,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "enterprise-department-admin";
const ADMIN_CLIENT_SECRET: &str = "K7DepartmentAdmin#123";
const MANAGER_PASSWORD: &str = "K7DepartmentManager#123";

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for Enterprise PostgreSQL acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn test_server() -> TestServer {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for Enterprise HTTP acceptance");
    let config = Config {
        environment: "test".to_string(),
        database_url: database_url.clone(),
        redis_url: None,
        oauth_state_backend: "postgres".to_string(),
        security_state_backend: "postgres".to_string(),
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await
    .expect("initialize database-backed Enterprise router");
    TestServer::new(app)
}

async fn login_user(server: &TestServer, username: &str, organization_id: &str) -> String {
    let response = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": username,
            "client_secret": MANAGER_PASSWORD,
            "organization_id": organization_id,
        }))
        .await;
    assert_eq!(
        response.status_code(),
        200,
        "organization user login must succeed"
    );
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("organization access token")
        .to_string()
}

async fn login_platform_admin(server: &TestServer) -> String {
    let response = server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET,
        }))
        .await;
    assert_eq!(
        response.status_code(),
        200,
        "platform admin login must succeed"
    );
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("platform access token")
        .to_string()
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn department_migration_is_idempotent_and_hierarchy_is_organization_scoped() {
    let pool = test_pool().await;
    let migration = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/20261223100000_add_departments.sql"
    ))
    .expect("read department migration body");
    sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
        .execute(&pool)
        .await
        .expect("department migration must be safe to rerun");

    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("enterprise-department-a-{suffix}"),
        "Enterprise Department A",
        "customer",
    )
    .await
    .expect("create organization A");
    let organization_b = create_organization(
        &pool,
        &format!("enterprise-department-b-{suffix}"),
        "Enterprise Department B",
        "customer",
    )
    .await
    .expect("create organization B");

    let root = create_department_for_platform(
        &pool,
        &organization_a.id,
        &keylo::models::CreateDepartmentRequest {
            code: "root".to_string(),
            name: "Root".to_string(),
            parent_id: None,
            sort_order: Some(1),
        },
    )
    .await
    .expect("create root department");
    let child = create_department_for_platform(
        &pool,
        &organization_a.id,
        &keylo::models::CreateDepartmentRequest {
            code: "child".to_string(),
            name: "Child".to_string(),
            parent_id: Some(root.id.clone()),
            sort_order: Some(2),
        },
    )
    .await
    .expect("create child department");
    assert_eq!(child.organization_id, organization_a.id);
    assert_eq!(child.tenant_id, "tenant-default");

    let cycle = update_department_for_platform(
        &pool,
        &organization_a.id,
        &root.id,
        &keylo::models::UpdateDepartmentRequest {
            code: None,
            name: None,
            parent_id: Some(Some(child.id.clone())),
            sort_order: None,
        },
    )
    .await;
    assert!(
        cycle.is_err(),
        "a parent update must reject hierarchy cycles"
    );

    let cross_parent = create_department_for_platform(
        &pool,
        &organization_b.id,
        &keylo::models::CreateDepartmentRequest {
            code: "cross-parent".to_string(),
            name: "Cross parent".to_string(),
            parent_id: Some(root.id.clone()),
            sort_order: Some(1),
        },
    )
    .await;
    assert!(
        cross_parent.is_err(),
        "a parent from another Organization must fail"
    );

    let self_parent = sqlx::query(
        "INSERT INTO departments
            (id, tenant_id, organization_id, code, name, parent_id)
         VALUES ($1, $2, $3, 'self-parent', 'Self parent', $1)",
    )
    .bind(format!("enterprise-self-parent-{suffix}"))
    .bind("tenant-default")
    .bind(&organization_a.id)
    .execute(&pool)
    .await;
    assert!(
        self_parent.is_err(),
        "a department cannot be its own parent"
    );

    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean department organizations");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn department_http_boundaries_cover_manager_platform_and_cross_organization_denials() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("enterprise-http-a-{suffix}"),
        "Enterprise HTTP A",
        "customer",
    )
    .await
    .expect("create HTTP organization A");
    let organization_b = create_organization(
        &pool,
        &format!("enterprise-http-b-{suffix}"),
        "Enterprise HTTP B",
        "customer",
    )
    .await
    .expect("create HTTP organization B");
    let manager = create_user(
        &pool,
        &format!("enterprise-http-manager-{suffix}"),
        &format!("enterprise-http-manager-{suffix}@example.test"),
        Some(MANAGER_PASSWORD),
    )
    .await
    .expect("create manager user");
    let principal = get_principal_by_ref(&pool, "user", &manager.id)
        .await
        .expect("read manager principal")
        .expect("manager principal exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal.id,
        "active",
        None,
        Some("admin"),
    )
    .await
    .expect("activate organization manager");

    let server = test_server().await;
    let manager_token = login_user(&server, &manager.username, &organization_a.id).await;
    let platform_token = login_platform_admin(&server).await;

    let created = server
        .post(&format!(
            "/v1/organizations/{}/departments",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .json(&json!({"code": "engineering", "name": "Engineering", "sort_order": 10}))
        .await;
    assert_eq!(
        created.status_code(),
        200,
        "organization manager can create"
    );
    let created_body: Value = created.json();
    let department_id = created_body["data"]["id"]
        .as_str()
        .expect("created department id")
        .to_string();

    let listed = server
        .get(&format!(
            "/v1/organizations/{}/departments",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(listed.status_code(), 200);
    assert_eq!(listed.json::<Value>()["data"].as_array().unwrap().len(), 1);

    let updated = server
        .put(&format!(
            "/v1/organizations/{}/departments/{department_id}",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .json(&json!({"name": "Platform Engineering"}))
        .await;
    assert_eq!(
        updated.status_code(),
        200,
        "organization manager can update"
    );

    let deactivated = server
        .post(&format!(
            "/v1/organizations/{}/departments/{department_id}/deactivate",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(
        deactivated.status_code(),
        200,
        "organization manager can deactivate"
    );
    assert!(!deactivated.json::<Value>()["data"]["active"]
        .as_bool()
        .expect("active flag"));

    let cross_organization = server
        .get(&format!(
            "/v1/organizations/{}/departments",
            organization_b.id
        ))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(
        cross_organization.status_code(),
        403,
        "manager cannot select another organization"
    );

    let platform_list = server
        .get(&format!(
            "/v1/admin/organizations/{}/departments",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(platform_list.status_code(), 200, "platform admin can list");

    let unknown = server
        .get("/v1/admin/organizations/missing-organization/departments")
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(
        unknown.status_code(),
        404,
        "missing organization is not found"
    );

    let manager_platform = server
        .get(&format!(
            "/v1/admin/organizations/{}/departments",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(
        manager_platform.status_code(),
        403,
        "organization manager is not platform admin"
    );

    let no_context = server
        .get(&format!(
            "/v1/organizations/{}/departments",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(
        no_context.status_code(),
        403,
        "platform token has no organization manager context"
    );

    sqlx::query("DELETE FROM refresh_sessions WHERE organization_id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean organization refresh sessions");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&manager.id)
        .execute(&pool)
        .await
        .expect("clean manager user");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean HTTP organizations");
    pool.close().await;
}
