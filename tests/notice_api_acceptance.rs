//! Enterprise announcement and user-notification acceptance against fresh PostgreSQL 17.
//!
//! The tests stay ignored by default because they create and drop disposable
//! databases. They exercise the real migration, RLS transaction scopes, notice
//! lifecycle, notification inbox, audit rows, and route policy boundaries.

use anyhow::Context;
use axum_test::TestServer;
use keylo::{
    api_registry::{AccessType, HttpMethod},
    config::Config,
    db::{self, *},
    models::{
        CreateNoticeRequest, NoticeListQuery, PublishNoticeRequest, UpdateNoticeRequest,
        UserNotificationListQuery,
    },
    operation_pdp::{evaluate, OperationPdpError, OperationRequest},
    startup,
};
use sqlx::PgPool;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_notice_")
        .expect("only generated Enterprise databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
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

async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_enterprise_notice_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    let pool = db::init_db_pool(&database_url_for_name(&configured_url, &database_name)?).await?;
    Ok((maintenance_url, database_name, pool))
}

async fn create_active_user(pool: &PgPool, username: &str) -> anyhow::Result<String> {
    Ok(db::create_user(
        pool,
        username,
        &format!("{username}@example.test"),
        Some("K7NoticeUser#123"),
    )
    .await?
    .id)
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn notice_migration_lifecycle_inbox_and_scopes() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("migration rerun must be idempotent")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261223141000_add_notices_and_user_notifications.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("notice migration body must be safe to rerun")?;
        assert!(db::migration_status(&pool).await?.current);

        let user_a =
            create_active_user(&pool, &format!("enterprise-notice-a-{}", Uuid::new_v4())).await?;
        let user_b =
            create_active_user(&pool, &format!("enterprise-notice-b-{}", Uuid::new_v4())).await?;
        let draft = db::create_notice_for_platform_with_actor(
            &pool,
            &CreateNoticeRequest {
                title: "Maintenance notice".to_owned(),
                content: "The service will restart during the window.".to_owned(),
                publish_at: None,
            },
            Some("enterprise-notice-test-actor"),
        )
        .await?;
        assert_eq!(draft.status, "draft");
        assert_eq!(draft.version, 1);
        assert!(
            list_user_notifications(&pool, &user_a, &UserNotificationListQuery::default(), 50, 0,)
                .await?
                .0
                .is_empty(),
            "draft notices must not enter a user inbox"
        );

        let updated = update_notice_for_platform_with_actor(
            &pool,
            &draft.id,
            &UpdateNoticeRequest {
                title: Some("Updated maintenance notice".to_owned()),
                expected_version: Some(1),
                ..Default::default()
            },
            Some("enterprise-notice-test-actor"),
        )
        .await?
        .expect("draft notice must be updatable");
        assert_eq!(updated.title, "Updated maintenance notice");
        assert_eq!(updated.version, 2);
        let stale = update_notice_for_platform_with_actor(
            &pool,
            &draft.id,
            &UpdateNoticeRequest {
                content: Some("stale".to_owned()),
                expected_version: Some(1),
                ..Default::default()
            },
            Some("enterprise-notice-test-actor"),
        )
        .await
        .expect_err("stale notice update must conflict");
        assert_eq!(stale.to_string(), "notice_version_conflict");

        let published = publish_notice_for_platform_with_actor(
            &pool,
            &draft.id,
            &PublishNoticeRequest {
                publish_at: None,
                expected_version: Some(2),
            },
            Some("enterprise-notice-test-actor"),
        )
        .await?
        .expect("notice must publish");
        assert_eq!(published.status, "published");
        assert_eq!(published.version, 3);
        let (all_a, has_more) =
            list_user_notifications(&pool, &user_a, &UserNotificationListQuery::default(), 1, 0)
                .await?;
        assert_eq!(all_a.len(), 1);
        assert!(!has_more);
        assert_eq!(all_a[0].notice_id, draft.id);
        assert!(all_a[0].read_at.is_none());
        assert_eq!(
            get_user_notification(&pool, &user_b, &draft.id)
                .await?
                .expect("second active user receives published notice")
                .user_id,
            user_b
        );

        let marked = mark_user_notification_read(&pool, &user_a, &draft.id)
            .await?
            .expect("own notification must be markable as read");
        assert!(marked.read_at.is_some());
        assert!(
            list_user_notifications(
                &pool,
                &user_a,
                &UserNotificationListQuery {
                    unread_only: Some(true),
                    ..Default::default()
                },
                50,
                0,
            )
            .await?
            .0
            .is_empty(),
            "read notification must leave the unread inbox"
        );
        assert!(
            get_user_notification(&pool, &user_b, &Uuid::new_v4().to_string())
                .await?
                .is_none(),
            "unknown notification must return not found"
        );

        let role_name = format!("enterprise_notice_rls_{}", Uuid::new_v4().simple());
        assert!(role_name.starts_with("enterprise_notice_rls_"));
        assert_eq!(role_name.len(), "enterprise_notice_rls_".len() + 32);
        let create_role = format!("CREATE ROLE \"{role_name}\" NOSUPERUSER NOBYPASSRLS NOLOGIN");
        sqlx::raw_sql(sqlx::AssertSqlSafe(create_role))
            .execute(&pool)
            .await?;
        let grant_role = format!(
            "GRANT USAGE ON SCHEMA public TO \"{role_name}\";
             GRANT SELECT ON notices, user_notifications, audit_logs TO \"{role_name}\""
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(grant_role))
            .execute(&pool)
            .await?;

        let mut self_scope = pool.begin().await?;
        let set_self_role = format!("SET LOCAL ROLE \"{role_name}\"");
        sqlx::raw_sql(sqlx::AssertSqlSafe(set_self_role))
            .execute(&mut *self_scope)
            .await?;
        db::set_user_scope(&mut self_scope, &user_a).await?;
        let self_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_notifications")
            .fetch_one(&mut *self_scope)
            .await?;
        assert_eq!(self_count, 1, "SELF RLS must expose only the current user");
        let cross_user_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_notifications WHERE user_id = $1")
                .bind(&user_b)
                .fetch_one(&mut *self_scope)
                .await?;
        assert_eq!(cross_user_count, 0, "SELF RLS must hide another user's row");
        self_scope.commit().await?;

        let mut global_scope = pool.begin().await?;
        let set_global_role = format!("SET LOCAL ROLE \"{role_name}\"");
        sqlx::raw_sql(sqlx::AssertSqlSafe(set_global_role))
            .execute(&mut *global_scope)
            .await?;
        db::set_global_scope(&mut global_scope).await?;
        let global_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_notifications")
            .fetch_one(&mut *global_scope)
            .await?;
        assert_eq!(global_count, 2, "Global scope must see the fan-out rows");
        let audit_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE event_type LIKE 'notice.%'")
                .fetch_one(&mut *global_scope)
                .await?;
        assert!(audit_count >= 3, "create/update/publish must be audited");
        global_scope.commit().await?;

        let drop_role =
            format!("DROP OWNED BY \"{role_name}\"; DROP ROLE IF EXISTS \"{role_name}\"");
        sqlx::raw_sql(sqlx::AssertSqlSafe(drop_role))
            .execute(&pool)
            .await?;

        let archived = archive_notice_for_platform_with_actor(
            &pool,
            &draft.id,
            Some("enterprise-notice-test-actor"),
        )
        .await?
        .expect("published notice must archive");
        assert_eq!(archived.status, "archived");
        assert!(
            get_user_notification(&pool, &user_a, &draft.id)
                .await?
                .is_none(),
            "archived notice must leave the user inbox"
        );
        let deleted = delete_notice_for_platform_with_actor(
            &pool,
            &draft.id,
            Some("enterprise-notice-test-actor"),
        )
        .await?
        .expect("archived notice must be soft deletable");
        assert!(deleted.deleted_at.is_some());
        assert!(get_notice_for_platform(&pool, &draft.id).await?.is_none());
        let (empty, _) =
            list_notices_for_platform(&pool, &NoticeListQuery::default(), 50, 0).await?;
        assert!(
            empty.is_empty(),
            "soft-deleted notice must be hidden by default"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn notice_routes_reject_anonymous_and_missing_permissions() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let configured_url = std::env::var("TEST_DATABASE_URL")?;
        let database_url = database_url_for_name(&configured_url, &database_name)?;
        let config = Config {
            environment: "test".to_owned(),
            database_url: database_url.clone(),
            oauth_state_backend: "postgres".to_owned(),
            security_state_backend: "postgres".to_owned(),
            ..Config::default()
        };
        let app = startup::init_app_router_with_db_and_admin(
            config,
            &database_url,
            "enterprise-notice-admin",
            "K7NoticeAdmin#123",
        )
        .await?;
        let server = TestServer::new(app);
        assert_eq!(
            server.get("/v1/user/notifications").await.status_code(),
            401
        );
        assert!(matches!(
            evaluate(OperationRequest {
                method: HttpMethod::Get,
                path: "/v1/admin/notices",
                access_type: Some(AccessType::PlatformAdmin),
                application_scope: Some("admin"),
                organization_id: None,
                permissions: &[],
            }),
            Err(OperationPdpError::PermissionRequired(_))
        ));
        assert!(matches!(
            evaluate(OperationRequest {
                method: HttpMethod::Get,
                path: "/v1/user/notifications",
                access_type: Some(AccessType::Admin),
                application_scope: Some("admin"),
                organization_id: None,
                permissions: &["user.self"],
            }),
            Err(OperationPdpError::AccessTypeMismatch)
        ));
        pool.close().await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
