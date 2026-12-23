//! Enterprise Post API acceptance against a fresh PostgreSQL 17 database.
//!
//! The ignored tests use the real database router. They cover migration
//! reruns, organization/Tenant scope, manager and platform authorization, and
//! cross-organization target rejection.

use axum_test::TestServer;
use keylo::{
    config::Config,
    db::{
        create_organization, create_post_for_platform, create_user, get_principal_by_ref,
        init_db_pool, run_migrations, update_post_for_platform, upsert_organization_membership,
    },
    startup,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "enterprise-post-admin";
const ADMIN_CLIENT_SECRET: &str = "K7PostAdmin#123";
const MANAGER_PASSWORD: &str = "K7PostManager#123";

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
async fn post_migration_is_idempotent_and_cross_organization_targets_are_rejected() {
    let pool = test_pool().await;
    let migration = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/20261223110000_add_posts.sql"
    ))
    .expect("read post migration body");
    sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
        .execute(&pool)
        .await
        .expect("post migration must be safe to rerun");

    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("enterprise-post-a-{suffix}"),
        "Enterprise Post A",
        "customer",
    )
    .await
    .expect("create organization A");
    let organization_b = create_organization(
        &pool,
        &format!("enterprise-post-b-{suffix}"),
        "Enterprise Post B",
        "customer",
    )
    .await
    .expect("create organization B");

    let post = create_post_for_platform(
        &pool,
        &organization_a.id,
        &keylo::models::CreatePostRequest {
            code: "engineer".to_string(),
            name: "Engineer".to_string(),
            sort_order: Some(1),
        },
    )
    .await
    .expect("create post");
    assert_eq!(post.organization_id, organization_a.id);
    assert_eq!(post.tenant_id, "tenant-default");
    assert!(post.active);

    let cross_organization_update = update_post_for_platform(
        &pool,
        &organization_b.id,
        &post.id,
        &keylo::models::UpdatePostRequest {
            code: None,
            name: Some("Wrong organization".to_string()),
            sort_order: None,
        },
    )
    .await
    .expect("cross-organization update query should complete");
    assert!(
        cross_organization_update.is_none(),
        "a post target from another Organization must not be updated"
    );

    let cross_organization_deactivate =
        keylo::db::deactivate_post_for_platform(&pool, &organization_b.id, &post.id)
            .await
            .expect("cross-organization deactivate query should complete");
    assert!(
        cross_organization_deactivate.is_none(),
        "a post target from another Organization must not be deactivated"
    );

    let unchanged: (String, bool) =
        sqlx::query_as("SELECT organization_id, active FROM posts WHERE id = $1")
            .bind(&post.id)
            .fetch_one(&pool)
            .await
            .expect("read post after cross-organization attempts");
    assert_eq!(unchanged.0, organization_a.id);
    assert!(unchanged.1);

    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization_a.id)
        .bind(&organization_b.id)
        .execute(&pool)
        .await
        .expect("clean post organizations");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn post_http_boundaries_cover_manager_platform_and_cross_organization_denials() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_organization(
        &pool,
        &format!("enterprise-post-http-a-{suffix}"),
        "Enterprise Post HTTP A",
        "customer",
    )
    .await
    .expect("create HTTP organization A");
    let organization_b = create_organization(
        &pool,
        &format!("enterprise-post-http-b-{suffix}"),
        "Enterprise Post HTTP B",
        "customer",
    )
    .await
    .expect("create HTTP organization B");
    let manager = create_user(
        &pool,
        &format!("enterprise-post-http-manager-{suffix}"),
        &format!("enterprise-post-http-manager-{suffix}@example.test"),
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
        .post(&format!("/v1/organizations/{}/posts", organization_a.id))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .json(&json!({"code": "engineering", "name": "Engineering", "sort_order": 10}))
        .await;
    assert_eq!(
        created.status_code(),
        200,
        "organization manager can create"
    );
    let created_body: Value = created.json();
    let post_id = created_body["data"]["id"]
        .as_str()
        .expect("created post id")
        .to_string();

    let listed = server
        .get(&format!("/v1/organizations/{}/posts", organization_a.id))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(listed.status_code(), 200);
    assert_eq!(listed.json::<Value>()["data"].as_array().unwrap().len(), 1);

    let updated = server
        .put(&format!(
            "/v1/organizations/{}/posts/{post_id}",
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
            "/v1/organizations/{}/posts/{post_id}/deactivate",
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

    let platform_update = server
        .put(&format!(
            "/v1/admin/organizations/{}/posts/{post_id}",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .json(&json!({"name": "Platform Updated"}))
        .await;
    assert_eq!(
        platform_update.status_code(),
        200,
        "platform admin can update"
    );

    let cross_organization_target = server
        .put(&format!(
            "/v1/admin/organizations/{}/posts/{post_id}",
            organization_b.id
        ))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .json(&json!({"name": "Must not cross"}))
        .await;
    assert_eq!(
        cross_organization_target.status_code(),
        404,
        "post target from another organization is not visible"
    );

    let cross_organization = server
        .get(&format!("/v1/organizations/{}/posts", organization_b.id))
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(
        cross_organization.status_code(),
        403,
        "manager cannot select another organization"
    );

    let platform_list = server
        .get(&format!(
            "/v1/admin/organizations/{}/posts",
            organization_a.id
        ))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(platform_list.status_code(), 200, "platform admin can list");

    let unknown = server
        .get("/v1/admin/organizations/missing-organization/posts")
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(
        unknown.status_code(),
        404,
        "missing organization is not found"
    );

    let manager_platform = server
        .get(&format!(
            "/v1/admin/organizations/{}/posts",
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
        .get(&format!("/v1/organizations/{}/posts", organization_a.id))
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
