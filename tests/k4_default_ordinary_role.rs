use anyhow::Context;
use keylo::db;
use keylo::models::{ORDINARY_USER_ROLE_NAME, USER_CLASS_EXTERNAL_CUSTOMER};
use sqlx::{PgPool, Row};

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_test_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_legacy_")
        .expect("Only generated integration databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn drop_test_database(maintenance_url: &str, database_name: &str) -> anyhow::Result<()> {
    assert_test_database_name(database_name);
    let maintenance_pool = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance_pool)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance_pool)
    .await?;
    maintenance_pool.close().await;
    Ok(())
}

async fn create_test_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_legacy_{}", uuid::Uuid::new_v4().simple());
    assert_test_database_name(&database_name);

    let maintenance_pool = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance_pool)
    .await?;
    maintenance_pool.close().await;

    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let pool = db::init_db_pool(&database_url).await?;
    Ok((maintenance_url, database_name, pool))
}

async fn assert_default_role_data(pool: &PgPool) -> anyhow::Result<()> {
    let role = sqlx::query(
        "SELECT id, assignable_to, system, scope
         FROM roles WHERE name = $1",
    )
    .bind(ORDINARY_USER_ROLE_NAME)
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        role.get::<String, _>("id") == "3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5",
        "ordinary_user must use the stable role id"
    );
    anyhow::ensure!(role.get::<String, _>("assignable_to") == "user");
    anyhow::ensure!(role.get::<bool, _>("system"));
    anyhow::ensure!(role.get::<String, _>("scope") == "platform");

    let permission_names: Vec<String> = sqlx::query_scalar(
        "SELECT p.name
         FROM role_permissions rp
         INNER JOIN roles r ON r.id = rp.role_id
         INNER JOIN permissions p ON p.id = rp.permission_id
         WHERE r.name = $1
         ORDER BY p.name",
    )
    .bind(ORDINARY_USER_ROLE_NAME)
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        permission_names
            == vec![
                "keylo:menu:dashboard:read".to_string(),
                "keylo:menu:profile:read".to_string(),
                "keylo:menu:sessions:read".to_string(),
            ],
        "ordinary_user must contain only the three read-only menu permissions"
    );

    let resource_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM resources
         WHERE app = 'keylo' AND resource_type = 'menu'
           AND code IN ('dashboard', 'profile', 'sessions')
           AND organization_id IS NULL",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        resource_count == 3,
        "three platform menu resources must exist"
    );

    let resource_permission_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM resources resource
         INNER JOIN resource_permissions rp ON rp.resource_id = resource.id
         INNER JOIN permissions permission ON permission.id = rp.permission_id
         WHERE resource.app = 'keylo' AND resource.resource_type = 'menu'
           AND resource.code IN ('dashboard', 'profile', 'sessions')
           AND permission.name LIKE 'keylo:menu:%:read'",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        resource_permission_count == 3,
        "each default menu resource must have one read permission"
    );
    Ok(())
}

#[tokio::test]
async fn postgres17_default_ordinary_role_is_seeded_idempotently_and_applied() {
    let (maintenance_url, database_name, pool) = create_test_database()
        .await
        .expect("create PostgreSQL 17 integration database");

    let result: anyhow::Result<()> = async {
        db::run_migrations(&pool).await?;
        // SQLx records a version only once. Execute the migration body again to
        // verify the seed itself is safe after a successful or partial run.
        sqlx::raw_sql(sqlx::AssertSqlSafe(include_str!(
            "../migrations/20261221100000_seed_default_ordinary_role_and_menus.sql"
        )))
        .execute(&pool)
        .await?;
        assert_default_role_data(&pool).await?;

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let registered = db::create_user(
            &pool,
            &format!("ordinary-register-{suffix}"),
            &format!("ordinary-register-{suffix}@example.test"),
            Some("OrdinaryUser#123"),
        )
        .await?;
        anyhow::ensure!(
            db::user_has_role(&pool, &registered.id, ORDINARY_USER_ROLE_NAME).await?,
            "registration must receive ordinary_user"
        );
        for permission in [
            "keylo:menu:dashboard:read",
            "keylo:menu:profile:read",
            "keylo:menu:sessions:read",
        ] {
            anyhow::ensure!(
                db::user_has_permission(&pool, &registered.id, permission).await?,
                "ordinary user must receive each default read permission"
            );
        }
        anyhow::ensure!(
            !db::user_has_permission(&pool, &registered.id, "admin.full").await?,
            "ordinary user must not receive admin.full"
        );
        let registered_principal = db::get_principal_by_ref(&pool, "user", &registered.id)
            .await?
            .context("registered principal")?;
        let resources = db::authorized_resources_for_principal(
            &pool,
            &registered_principal.id,
            "keylo",
            "menu",
        )
        .await?;
        anyhow::ensure!(
            resources.len() == 3,
            "ordinary user must see three menu resources"
        );

        let (provisioned, roles, permissions) = db::provision_user_with_roles_as_class(
            &pool,
            &format!("ordinary-provision-{suffix}"),
            &format!("ordinary-provision-{suffix}@example.test"),
            Some("OrdinaryUser#123"),
            USER_CLASS_EXTERNAL_CUSTOMER,
            &[],
            &[],
        )
        .await?;
        anyhow::ensure!(
            roles
                .iter()
                .any(|role| role.name == ORDINARY_USER_ROLE_NAME),
            "administrator-created users without explicit roles must receive ordinary_user"
        );
        anyhow::ensure!(
            permissions.len() == 3
                && permissions
                    .iter()
                    .all(|permission| permission.name.ends_with(":read")),
            "provisioned ordinary user must receive only read-only menu permissions"
        );

        let admin_name = format!("ordinary-bootstrap-{suffix}");
        let admin_config = keylo::config::Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(admin_name.clone()),
            super_admin_email: Some(format!("{admin_name}@example.test")),
            super_admin_password: Some("BootstrapAdmin#123".to_string()),
            ..keylo::config::Config::default()
        };
        db::seed_super_admin_user(&pool, &admin_config).await?;
        let admin = db::get_user_by_username(&pool, &admin_name)
            .await?
            .context("bootstrap admin")?;
        anyhow::ensure!(
            db::user_has_role(&pool, &admin.id, "super_admin").await?,
            "bootstrap admin must receive super_admin"
        );
        anyhow::ensure!(
            !db::user_has_role(&pool, &admin.id, ORDINARY_USER_ROLE_NAME).await?,
            "bootstrap admin must not retain ordinary_user"
        );
        anyhow::ensure!(
            db::user_has_permission(&pool, &admin.id, "admin.full").await?,
            "bootstrap admin must receive admin.full"
        );

        // Keep the explicit class assertion in the acceptance test so a future
        // default role change cannot silently turn the bootstrap account into a customer.
        anyhow::ensure!(
            admin.user_class == keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            "bootstrap admin must be an internal employee"
        );
        anyhow::ensure!(
            provisioned.user_class == USER_CLASS_EXTERNAL_CUSTOMER,
            "default provisioned account must remain an external customer"
        );
        Ok(())
    }
    .await;

    pool.close().await;
    let cleanup = drop_test_database(&maintenance_url, &database_name).await;
    result.expect("default ordinary role PostgreSQL acceptance");
    cleanup.expect("remove temporary PostgreSQL integration database");
}
