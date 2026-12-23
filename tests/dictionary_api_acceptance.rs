//! Enterprise platform-global dictionary acceptance against a fresh PostgreSQL 17 database.
//!
//! The ignored tests use the real database router. They cover migration reruns,
//! global-scope lifecycle/version checks, platform-admin authorization, audit
//! records, and database constraints.

use axum_test::TestServer;
use keylo::{
    config::Config,
    db::{
        create_dictionary_data_for_platform, create_dictionary_type_for_platform,
        create_organization, create_user, get_principal_by_ref, init_db_pool, run_migrations,
        set_global_scope, update_dictionary_type_for_platform, upsert_organization_membership,
    },
    models::{
        CreateDictionaryDataRequest, CreateDictionaryTypeRequest, DictionaryTypeListQuery,
        UpdateDictionaryTypeRequest,
    },
    startup,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "enterprise-dictionary-admin";
const ADMIN_CLIENT_SECRET: &str = "K7DictionaryAdmin#123";
const MANAGER_PASSWORD: &str = "K7DictionaryManager#123";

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
async fn dictionary_migration_is_idempotent_and_global_lifecycle_is_versioned() {
    let pool = test_pool().await;
    let migration = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/20261223120000_add_global_dictionaries.sql"
    ))
    .expect("read dictionary migration body");
    sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
        .execute(&pool)
        .await
        .expect("dictionary migration must be safe to rerun");

    let suffix = Uuid::new_v4().simple().to_string();
    let dictionary_type = create_dictionary_type_for_platform(
        &pool,
        &CreateDictionaryTypeRequest {
            code: format!("enterprise_dictionary_type_{suffix}"),
            name: "Enterprise Dictionary Type".to_string(),
            label: Some("Enterprise Dictionary Type".to_string()),
            status: None,
            enabled: None,
            remark: Some("lifecycle acceptance".to_string()),
        },
    )
    .await
    .expect("create global dictionary type");
    assert_eq!(dictionary_type.status, "active");
    assert!(dictionary_type.enabled);
    assert_eq!(dictionary_type.version, 1);

    let dictionary_data = create_dictionary_data_for_platform(
        &pool,
        &CreateDictionaryDataRequest {
            dictionary_type_id: dictionary_type.id.clone(),
            code: Some("active".to_string()),
            name: Some("Active".to_string()),
            label: "Active".to_string(),
            value: "active".to_string(),
            sort_order: Some(1),
            is_default: Some(true),
            enabled: None,
            status: None,
            remark: None,
        },
    )
    .await
    .expect("create global dictionary data");
    assert_eq!(dictionary_data.dictionary_type_id, dictionary_type.id);
    assert!(dictionary_data.is_default);

    let updated = update_dictionary_type_for_platform(
        &pool,
        &dictionary_type.id,
        &UpdateDictionaryTypeRequest {
            name: Some("Updated Dictionary Type".to_string()),
            version: Some(dictionary_type.version),
            ..Default::default()
        },
    )
    .await
    .expect("update dictionary type")
    .expect("updated dictionary type exists");
    assert_eq!(updated.name, "Updated Dictionary Type");
    assert_eq!(updated.version, 2);

    let stale = update_dictionary_type_for_platform(
        &pool,
        &dictionary_type.id,
        &UpdateDictionaryTypeRequest {
            label: Some("stale write".to_string()),
            version: Some(dictionary_type.version),
            ..Default::default()
        },
    )
    .await;
    assert!(stale.is_err(), "stale dictionary version must be rejected");

    let type_delete_with_data =
        keylo::db::delete_dictionary_type_for_platform(&pool, &dictionary_type.id).await;
    assert!(
        type_delete_with_data.is_err(),
        "a dictionary type with values must not be deleted"
    );

    let deactivated_data =
        keylo::db::deactivate_dictionary_data_for_platform(&pool, &dictionary_data.id)
            .await
            .expect("deactivate dictionary data")
            .expect("dictionary data exists");
    assert!(!deactivated_data.enabled);
    assert_eq!(deactivated_data.status, "disabled");
    keylo::db::delete_dictionary_data_for_platform(&pool, &dictionary_data.id)
        .await
        .expect("delete dictionary data")
        .expect("deleted dictionary data exists");

    let deactivated_type =
        keylo::db::deactivate_dictionary_type_for_platform(&pool, &dictionary_type.id)
            .await
            .expect("deactivate dictionary type")
            .expect("dictionary type exists");
    assert!(!deactivated_type.enabled);
    assert_eq!(deactivated_type.status, "disabled");
    keylo::db::delete_dictionary_type_for_platform(&pool, &dictionary_type.id)
        .await
        .expect("delete dictionary type")
        .expect("deleted dictionary type exists");

    assert!(
        keylo::db::get_dictionary_type_for_platform(&pool, &dictionary_type.id)
            .await
            .expect("read deleted dictionary type")
            .is_none(),
        "deleted dictionary type must be hidden from direct reads"
    );
    assert!(
        keylo::db::update_dictionary_type_for_platform(
            &pool,
            &dictionary_type.id,
            &UpdateDictionaryTypeRequest {
                name: Some("must remain deleted".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("update deleted dictionary type")
        .is_none(),
        "deleted dictionary type must not be mutable"
    );
    assert!(
        keylo::db::get_dictionary_data_for_platform(&pool, &dictionary_data.id)
            .await
            .expect("read deleted dictionary data")
            .is_none(),
        "deleted dictionary data must be hidden from direct reads"
    );

    let (visible, _) = keylo::db::list_dictionary_types_for_platform(
        &pool,
        &DictionaryTypeListQuery {
            code: Some(dictionary_type.code),
            ..Default::default()
        },
        50,
        0,
    )
    .await
    .expect("list active dictionary types");
    assert!(
        visible.is_empty(),
        "deleted dictionary type is hidden by default"
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn dictionary_constraints_reject_invalid_values_and_duplicates() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let code = format!("enterprise_dictionary_constraints_{suffix}");
    let dictionary_type = create_dictionary_type_for_platform(
        &pool,
        &CreateDictionaryTypeRequest {
            code: code.clone(),
            name: "Constraint Dictionary".to_string(),
            label: None,
            status: None,
            enabled: None,
            remark: None,
        },
    )
    .await
    .expect("create constraint dictionary type");

    let duplicate_type = create_dictionary_type_for_platform(
        &pool,
        &CreateDictionaryTypeRequest {
            code,
            name: "Duplicate Dictionary".to_string(),
            label: None,
            status: None,
            enabled: None,
            remark: None,
        },
    )
    .await;
    assert!(
        duplicate_type.is_err(),
        "dictionary type code must be unique"
    );

    let invalid_sort_order = create_dictionary_data_for_platform(
        &pool,
        &CreateDictionaryDataRequest {
            dictionary_type_id: dictionary_type.id.clone(),
            code: None,
            name: None,
            label: "Invalid".to_string(),
            value: "invalid".to_string(),
            sort_order: Some(-1),
            is_default: None,
            enabled: None,
            status: None,
            remark: None,
        },
    )
    .await;
    assert!(
        invalid_sort_order.is_err(),
        "negative sort_order must be rejected"
    );

    let missing_type = create_dictionary_data_for_platform(
        &pool,
        &CreateDictionaryDataRequest {
            dictionary_type_id: format!("missing-{suffix}"),
            code: Some("missing".to_string()),
            name: None,
            label: "Missing type".to_string(),
            value: "missing".to_string(),
            sort_order: None,
            is_default: None,
            enabled: None,
            status: None,
            remark: None,
        },
    )
    .await;
    assert!(
        missing_type.is_err(),
        "dictionary data must reference a type"
    );

    let data = create_dictionary_data_for_platform(
        &pool,
        &CreateDictionaryDataRequest {
            dictionary_type_id: dictionary_type.id.clone(),
            code: Some("duplicate".to_string()),
            name: None,
            label: "Duplicate".to_string(),
            value: "duplicate".to_string(),
            sort_order: None,
            is_default: None,
            enabled: None,
            status: None,
            remark: None,
        },
    )
    .await
    .expect("create first dictionary value");
    let duplicate_data = create_dictionary_data_for_platform(
        &pool,
        &CreateDictionaryDataRequest {
            dictionary_type_id: dictionary_type.id.clone(),
            code: Some("duplicate".to_string()),
            name: None,
            label: "Duplicate again".to_string(),
            value: "duplicate-again".to_string(),
            sort_order: None,
            is_default: None,
            enabled: None,
            status: None,
            remark: None,
        },
    )
    .await;
    assert!(
        duplicate_data.is_err(),
        "dictionary data code must be unique per type"
    );

    let mut transaction = pool.begin().await.expect("begin constraint transaction");
    set_global_scope(&mut transaction)
        .await
        .expect("set Global dictionary scope");
    let invalid_type = sqlx::query(
        "INSERT INTO dictionary_types (id, code, name, label)
         VALUES ($1, '', 'Invalid', 'Invalid')",
    )
    .bind(format!("invalid-type-{suffix}"))
    .execute(&mut *transaction)
    .await;
    assert!(
        invalid_type.is_err(),
        "database check must reject empty type code"
    );
    transaction.rollback().await.expect("rollback invalid type");

    let mut transaction = pool.begin().await.expect("begin foreign key transaction");
    set_global_scope(&mut transaction)
        .await
        .expect("set Global dictionary scope");
    let invalid_foreign_key = sqlx::query(
        "INSERT INTO dictionary_data
            (id, dictionary_type_id, code, name, label, value)
         VALUES ($1, $2, 'orphan', 'Orphan', 'Orphan', 'orphan')",
    )
    .bind(format!("orphan-data-{suffix}"))
    .bind(format!("missing-type-{suffix}"))
    .execute(&mut *transaction)
    .await;
    assert!(
        invalid_foreign_key.is_err(),
        "database foreign key must reject orphan dictionary data"
    );
    transaction
        .rollback()
        .await
        .expect("rollback foreign key row");

    let mut transaction = pool
        .begin()
        .await
        .expect("begin constraint catalog transaction");
    set_global_scope(&mut transaction)
        .await
        .expect("set Global dictionary scope");
    let constraints: Vec<String> = sqlx::query_scalar(
        "SELECT conname::text
         FROM pg_constraint
         WHERE conrelid IN ('dictionary_types'::regclass, 'dictionary_data'::regclass)",
    )
    .fetch_all(&mut *transaction)
    .await
    .expect("read dictionary constraints");
    transaction
        .commit()
        .await
        .expect("commit constraint catalog read");
    for expected in [
        "dictionary_types_code_unique",
        "dictionary_data_type_code_unique",
        "dictionary_data_type_fkey",
        "dictionary_data_sort_order_check",
    ] {
        assert!(
            constraints.iter().any(|name| name == expected),
            "missing {expected}"
        );
    }

    keylo::db::delete_dictionary_data_for_platform(&pool, &data.id)
        .await
        .expect("delete constraint dictionary data")
        .expect("constraint dictionary data exists");
    keylo::db::delete_dictionary_type_for_platform(&pool, &dictionary_type.id)
        .await
        .expect("delete constraint dictionary type")
        .expect("constraint dictionary type exists");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn dictionary_http_boundaries_cover_platform_permission_and_audit() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("enterprise-dictionary-http-{suffix}"),
        "Enterprise Dictionary HTTP",
        "customer",
    )
    .await
    .expect("create dictionary HTTP organization");
    let manager = create_user(
        &pool,
        &format!("enterprise-dictionary-manager-{suffix}"),
        &format!("enterprise-dictionary-manager-{suffix}@example.test"),
        Some(MANAGER_PASSWORD),
    )
    .await
    .expect("create dictionary manager");
    let principal = get_principal_by_ref(&pool, "user", &manager.id)
        .await
        .expect("read dictionary manager principal")
        .expect("dictionary manager principal exists");
    upsert_organization_membership(
        &pool,
        &organization.id,
        &principal.id,
        "active",
        None,
        Some("admin"),
    )
    .await
    .expect("activate dictionary manager membership");

    let server = test_server().await;
    let manager_token = login_user(&server, &manager.username, &organization.id).await;
    let platform_token = login_platform_admin(&server).await;

    let manager_read = server
        .get("/v1/admin/dictionaries/types")
        .add_header("Authorization", format!("Bearer {manager_token}"))
        .await;
    assert_eq!(
        manager_read.status_code(),
        403,
        "tenant manager cannot read global dictionaries"
    );

    let created_type = server
        .post("/v1/admin/dictionaries/types")
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .json(&json!({
            "code": format!("enterprise-http-dictionary-{suffix}"),
            "name": "HTTP Dictionary",
            "label": "HTTP Dictionary"
        }))
        .await;
    assert_eq!(
        created_type.status_code(),
        200,
        "platform admin can create dictionary type"
    );
    let type_id = created_type.json::<Value>()["data"]["id"]
        .as_str()
        .expect("created dictionary type id")
        .to_string();

    let listed_types = server
        .get("/v1/admin/dictionaries/types?limit=10")
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(listed_types.status_code(), 200);
    assert!(listed_types.json::<Value>()["data"].as_array().is_some());

    let updated_type = server
        .put(&format!("/v1/admin/dictionaries/types/{type_id}"))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .json(&json!({"name": "HTTP Dictionary Updated", "version": 1}))
        .await;
    assert_eq!(
        updated_type.status_code(),
        200,
        "platform admin can update dictionary type"
    );

    let created_data = server
        .post("/v1/admin/dictionaries/data")
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .json(&json!({
            "dictionary_type_id": type_id,
            "code": "http-value",
            "name": "HTTP value",
            "label": "HTTP value",
            "value": "http-value"
        }))
        .await;
    assert_eq!(
        created_data.status_code(),
        200,
        "platform admin can create dictionary data"
    );
    let data_id = created_data.json::<Value>()["data"]["id"]
        .as_str()
        .expect("created dictionary data id")
        .to_string();

    let listed_data = server
        .get(&format!("/v1/admin/dictionaries/data?type_id={type_id}"))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(listed_data.status_code(), 200);
    assert_eq!(
        listed_data.json::<Value>()["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let type_delete_with_data = server
        .delete(&format!("/v1/admin/dictionaries/types/{type_id}"))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(
        type_delete_with_data.status_code(),
        409,
        "type deletion must protect values"
    );

    let deactivated_data = server
        .post(&format!("/v1/admin/dictionaries/data/{data_id}/deactivate"))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(deactivated_data.status_code(), 200);
    let deleted_data = server
        .delete(&format!("/v1/admin/dictionaries/data/{data_id}"))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(deleted_data.status_code(), 200);

    let refreshed = server
        .post("/v1/admin/dictionaries/cache/refresh")
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(refreshed.status_code(), 200);
    let deleted_type = server
        .delete(&format!("/v1/admin/dictionaries/types/{type_id}"))
        .add_header("Authorization", format!("Bearer {platform_token}"))
        .await;
    assert_eq!(deleted_type.status_code(), 200);

    let mut transaction = pool.begin().await.expect("begin dictionary audit read");
    set_global_scope(&mut transaction)
        .await
        .expect("set Global scope for dictionary audit read");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM audit_logs
         WHERE event_type LIKE 'dictionary.%' AND detail LIKE '%' || $1 || '%'",
    )
    .bind(&type_id)
    .fetch_one(&mut *transaction)
    .await
    .expect("read dictionary audit events");
    transaction
        .commit()
        .await
        .expect("commit dictionary audit read");
    assert!(
        audit_count >= 4,
        "dictionary writes must produce audit events"
    );

    sqlx::query("DELETE FROM refresh_sessions WHERE organization_id = $1")
        .bind(&organization.id)
        .execute(&pool)
        .await
        .expect("clean dictionary organization sessions");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization.id)
        .execute(&pool)
        .await
        .expect("clean dictionary HTTP organization");
    pool.close().await;
}
