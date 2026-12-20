//! Persistent task catalog and task-state acceptance against PostgreSQL 17.
//!
//! The ignored test creates a disposable database. It verifies migration replay,
//! catalog allowlisting, idempotent enqueue, cancellation, audit redaction, and
//! the platform-admin HTTP boundary.

use anyhow::Context;
use axum_test::TestServer;
use keylo::{config::Config, db, models::EnqueueSchedulerTaskRequest, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "scheduler-catalog-admin";
const ADMIN_CLIENT_SECRET: &str = "SchedulerCatalog#123";

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_scheduler_catalog_")
        .expect("only generated scheduler catalog databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn assert_generated_role_name(name: &str) {
    let suffix = name
        .strip_prefix("scheduler_catalog_runtime_")
        .expect("only generated scheduler catalog roles may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn fresh_database() -> anyhow::Result<(String, String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_scheduler_catalog_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url).await?;
    Ok((maintenance_url, database_name, database_url, pool))
}

async fn drop_database(maintenance_url: &str, database_name: &str) -> anyhow::Result<()> {
    assert_generated_database_name(database_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

async fn drop_role(maintenance_url: &str, role_name: &str) -> anyhow::Result<()> {
    assert_generated_role_name(role_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REASSIGN OWNED BY \"{role_name}\" TO CURRENT_USER;
         DROP OWNED BY \"{role_name}\";
         DROP ROLE IF EXISTS \"{role_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

async fn test_server(database_url: &str) -> anyhow::Result<TestServer> {
    let config = Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        redis_url: None,
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await?;
    Ok(TestServer::new(app))
}

async fn admin_token(server: &TestServer) -> anyhow::Result<String> {
    let response = server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET,
        }))
        .await;
    assert_eq!(response.status_code(), 200);
    Ok(response.json::<Value>()["access_token"]
        .as_str()
        .context("admin access token")?
        .to_owned())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the scheduler Rust acceptance step"]
async fn scheduler_catalog_persists_state_and_enforces_http_boundary() -> anyhow::Result<()> {
    let (maintenance_url, database_name, database_url, pool) = fresh_database().await?;
    let role_name = format!("scheduler_catalog_runtime_{}", Uuid::new_v4().simple());
    assert_generated_role_name(&role_name);
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("all migrations must be replayable")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261224080000_add_scheduler_task_catalog.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("task catalog migration body must be safe to replay")?;
        assert!(db::migration_status(&pool).await?.current);

        let catalog = db::list_scheduler_task_catalog(&pool).await?;
        let import = catalog
            .iter()
            .find(|entry| entry.task_type == "third-party-user-import")
            .context("seeded task type")?;
        assert!(import.enabled);
        assert_eq!(import.version, 1);
        assert_eq!(import.retry_limit, 3);
        assert_eq!(import.timeout_seconds, 3600);
        assert_eq!(import.cancellation_policy, "cooperative");
        assert_eq!(import.idempotency_policy, "required");

        let unknown = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "scheduler.function.call".to_owned(),
                input: json!({"function": "arbitrary"}),
                idempotency_key: Some("unknown-1".to_owned()),
            },
            "scheduler-test-actor",
        )
        .await
        .expect_err("unknown task types must be rejected");
        assert_eq!(unknown.to_string(), "scheduler_task_unknown");

        let missing_key = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "third-party-user-import".to_owned(),
                input: json!({"provider": "example", "users": []}),
                idempotency_key: None,
            },
            "scheduler-test-actor",
        )
        .await
        .expect_err("required idempotency keys must be enforced");
        assert_eq!(
            missing_key.to_string(),
            "scheduler_idempotency_key_required"
        );

        let input = json!({
            "provider": "example",
            "users": [],
            "credential": "sensitive-payload-not-in-audit"
        });
        let request = EnqueueSchedulerTaskRequest {
            task_type: "third-party-user-import".to_owned(),
            input: input.clone(),
            idempotency_key: Some(format!("scheduler-idempotency-{}", Uuid::new_v4().simple())),
        };
        let first = db::enqueue_scheduler_task(&pool, &request, "scheduler-test-actor").await?;
        assert!(!first.idempotent);
        assert_eq!(first.task.status, "queued");
        assert_eq!(first.task.attempts, 0);
        let second = db::enqueue_scheduler_task(&pool, &request, "scheduler-test-actor").await?;
        assert!(second.idempotent);
        assert_eq!(second.task.id, first.task.id);

        let conflict = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                input: json!({"provider": "different", "users": []}),
                ..request
            },
            "scheduler-test-actor",
        )
        .await
        .expect_err("same key with a different payload must conflict");
        assert_eq!(conflict.to_string(), "scheduler_idempotency_conflict");

        let persisted = db::get_scheduler_task(&pool, &first.task.id)
            .await?
            .context("enqueued task must be queryable")?;
        assert_eq!(persisted.status, "queued");
        let cancelled =
            db::cancel_persisted_scheduler_task(&pool, &first.task.id, "scheduler-test-actor")
                .await?
                .context("queued task must be cancellable")?;
        assert_eq!(cancelled.status, "cancelled");
        assert!(cancelled.cancelled_at.is_some());
        let second_cancel =
            db::cancel_persisted_scheduler_task(&pool, &first.task.id, "scheduler-test-actor")
                .await
                .expect_err("terminal task must not be cancelled twice");
        assert_eq!(second_cancel.to_string(), "scheduler_task_not_cancellable");

        let mut transaction = pool.begin().await?;
        db::set_global_scope(&mut transaction).await?;
        let audit_details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE actor = 'scheduler-test-actor' AND event_type LIKE 'scheduler.task.%'
             ORDER BY created_at",
        )
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        assert_eq!(audit_details.len(), 2);
        assert!(audit_details
            .iter()
            .all(|detail| !detail.contains("sensitive-payload-not-in-audit")));

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{role_name}\" NOSUPERUSER NOBYPASSRLS NOLOGIN;
             GRANT USAGE ON SCHEMA public TO \"{role_name}\";
             GRANT SELECT, INSERT, UPDATE ON public.scheduler_task_catalog TO \"{role_name}\";
             GRANT SELECT, INSERT, UPDATE ON public.scheduler_tasks TO \"{role_name}\";"
        )))
        .execute(&pool)
        .await?;
        let mut no_scope = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{role_name}\";
             SELECT set_config('keylo.scope', '', true);"
        )))
        .execute(&mut *no_scope)
        .await?;
        let hidden_count: i64 = sqlx::query_scalar("SELECT count(*) FROM scheduler_tasks")
            .fetch_one(&mut *no_scope)
            .await?;
        assert_eq!(
            hidden_count, 0,
            "runtime role must not read without global scope"
        );
        let denied_insert = sqlx::query(
            "INSERT INTO scheduler_tasks (id, task_type, task_version, input)
             VALUES ('scheduler-restricted', 'third-party-user-import', 1, '{}'::jsonb)",
        )
        .execute(&mut *no_scope)
        .await
        .expect_err("runtime role must not insert without global scope");
        assert!(denied_insert.to_string().contains("row-level security"));
        no_scope.commit().await?;

        let mut global_scope = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{role_name}\";
             SELECT set_config('keylo.scope', 'global', true);"
        )))
        .execute(&mut *global_scope)
        .await?;
        let visible_count: i64 = sqlx::query_scalar("SELECT count(*) FROM scheduler_tasks")
            .fetch_one(&mut *global_scope)
            .await?;
        assert!(visible_count >= 1, "global scope must expose durable tasks");
        global_scope.commit().await?;

        let server = test_server(&database_url).await?;
        let anonymous = server.get("/v1/admin/scheduler/catalog").await;
        assert_eq!(anonymous.status_code(), 401);
        let token = admin_token(&server).await?;
        let catalog_response = server
            .get("/v1/admin/scheduler/catalog")
            .add_header("authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(catalog_response.status_code(), 200);
        assert!(catalog_response.json::<Value>()["data"].is_array());

        let http_enqueue = server
            .post("/v1/admin/scheduler/tasks")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&json!({
                "task_type": "third-party-user-import",
                "input": {"provider": "http", "users": []},
                "idempotency_key": format!("http-{}", Uuid::new_v4().simple())
            }))
            .await;
        assert_eq!(http_enqueue.status_code(), 200);
        let body = http_enqueue.json::<Value>();
        assert_eq!(body["data"]["task"]["status"], "queued");
        assert!(!body.to_string().contains("users"));
        let task_id = body["data"]["task"]["id"]
            .as_str()
            .context("HTTP enqueue task id")?
            .to_owned();
        let http_cancel = server
            .post(&format!("/v1/admin/scheduler/tasks/{task_id}/cancel"))
            .add_header("authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(http_cancel.status_code(), 200);
        assert_eq!(http_cancel.json::<Value>()["data"]["status"], "cancelled");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let database_cleanup = drop_database(&maintenance_url, &database_name).await;
    let role_cleanup = drop_role(&maintenance_url, &role_name).await;
    database_cleanup?;
    role_cleanup?;
    result
}
