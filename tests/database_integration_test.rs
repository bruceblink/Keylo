use keylo::db;
use sqlx::PgPool;
use std::sync::LazyLock;
use tokio::sync::Mutex;

static DB_TEST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[cfg(test)]
mod database_tests {
    use super::*;
    use anyhow::Context;
    use std::borrow::Cow;

    const PRINCIPAL_RESOURCE_MIGRATION_VERSION: i64 = 20260606090000;
    const ORGANIZATION_DOMAIN_MIGRATION_VERSION: i64 = 20260809090000;

    /// Builds a migration set that represents the schema before one later migration.
    ///
    /// The test uses SQLx's original checksums and ledger behavior, so an upgrade
    /// from this prefix exercises the same migration engine as production startup.
    fn migrations_before(version: i64) -> sqlx::migrate::Migrator {
        let mut all = sqlx::migrate!("./migrations");
        all.migrations = Cow::Owned(
            all.iter()
                .filter(|migration| migration.version < version)
                .cloned()
                .collect(),
        );
        all
    }

    /// Replaces only the database component of a configured PostgreSQL URL.
    fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
        let mut url = url::Url::parse(database_url)?;
        url.set_path(&format!("/{database_name}"));
        Ok(url.to_string())
    }

    // PostgreSQL does not accept bind parameters for database identifiers.
    // Restrict dynamic DDL to the exact generated test database namespace.
    fn assert_legacy_test_database_name(name: &str) {
        let suffix = name
            .strip_prefix("keylo_legacy_")
            .expect("Only generated legacy test databases may be modified");
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    /// Drops one generated migration-test database after terminating its pooled connections.
    async fn drop_temporary_database(
        maintenance_url: &str,
        database_name: &str,
    ) -> anyhow::Result<()> {
        assert_legacy_test_database_name(database_name);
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

    /// 设置测试数据库
    async fn setup_test_db() -> anyhow::Result<PgPool> {
        let database_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL must be set for database integration tests")?;

        let pool = db::init_db_pool(&database_url)
            .await
            .context("connect to the PostgreSQL test database")?;

        // 运行迁移
        db::run_migrations(&pool)
            .await
            .context("run PostgreSQL test database migrations")?;

        // 清理测试数据，保留表结构
        sqlx::query(
            "TRUNCATE TABLE
                organization_role_bindings,
                organization_memberships,
                organizations,
                oidc_authorization_codes,
                oidc_clients,
                user_oauth_accounts,
                oauth_providers,
                role_permissions,
                user_roles,
                principal_roles,
                principals,
                permissions,
                roles,
                audit_logs,
                blacklisted_tokens,
                refresh_tokens,
                sessions,
                users,
                clients
             RESTART IDENTITY CASCADE",
        )
        .execute(&pool)
        .await
        .context("clean PostgreSQL test database")?;

        sqlx::query(
            "INSERT INTO organizations (id, slug, name, kind, status)
             VALUES ('org-internal', 'internal', 'Internal Organization', 'internal', 'active')",
        )
        .execute(&pool)
        .await
        .context("restore the internal organization test fixture")?;

        // The fixed support role is installed by a migration and is part of
        // the production contract, so restore it after the test-only cleanup
        // truncates the roles table.
        sqlx::query(
            "INSERT INTO roles (id, name, description, assignable_to, system, scope)
             VALUES (
                 '8b1e397a-3e9e-42e8-a49f-aea4720df74f',
                 'customer_support',
                 'Restricted, audited customer support access role',
                 'user',
                 TRUE,
                 'platform'
             )",
        )
        .execute(&pool)
        .await
        .context("restore the customer support role test fixture")?;

        // The default ordinary role and its read-only menu permissions are
        // installed by a migration. Restore them after the test-only cleanup
        // truncates role and permission rows.
        sqlx::raw_sql(
            r#"
            INSERT INTO roles (id, name, description, assignable_to, system, scope)
            VALUES (
                '3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5',
                'ordinary_user',
                'Default read-only role for ordinary users',
                'user',
                TRUE,
                'platform'
            )
            ON CONFLICT (id) DO NOTHING;

            INSERT INTO permissions (id, name, description)
            VALUES
                ('f1a5b2c3-d4e5-4678-9012-3456789abc01', 'keylo:menu:dashboard:read', 'Read the default dashboard menu'),
                ('f1a5b2c3-d4e5-4678-9012-3456789abc02', 'keylo:menu:profile:read', 'Read the current user profile menu'),
                ('f1a5b2c3-d4e5-4678-9012-3456789abc03', 'keylo:menu:sessions:read', 'Read the current user sessions menu')
            ON CONFLICT (id) DO NOTHING;

            INSERT INTO resources (id, app, resource_type, code, name, display_order, description, active)
            VALUES
                ('e1a5b2c3-d4e5-4678-9012-3456789abc01', 'keylo', 'menu', 'dashboard', 'Dashboard', 10, 'Default dashboard menu', TRUE),
                ('e1a5b2c3-d4e5-4678-9012-3456789abc02', 'keylo', 'menu', 'profile', 'Profile', 20, 'Current user profile menu', TRUE),
                ('e1a5b2c3-d4e5-4678-9012-3456789abc03', 'keylo', 'menu', 'sessions', 'Sessions', 30, 'Current user sessions menu', TRUE)
            ON CONFLICT (id) DO NOTHING;

            INSERT INTO role_permissions (role_id, permission_id)
            SELECT '3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5', permission.id
            FROM permissions permission
            WHERE permission.id IN (
                'f1a5b2c3-d4e5-4678-9012-3456789abc01',
                'f1a5b2c3-d4e5-4678-9012-3456789abc02',
                'f1a5b2c3-d4e5-4678-9012-3456789abc03'
            )
            ON CONFLICT DO NOTHING;

            INSERT INTO resource_permissions (resource_id, permission_id)
            VALUES
                ('e1a5b2c3-d4e5-4678-9012-3456789abc01', 'f1a5b2c3-d4e5-4678-9012-3456789abc01'),
                ('e1a5b2c3-d4e5-4678-9012-3456789abc02', 'f1a5b2c3-d4e5-4678-9012-3456789abc02'),
                ('e1a5b2c3-d4e5-4678-9012-3456789abc03', 'f1a5b2c3-d4e5-4678-9012-3456789abc03')
            ON CONFLICT DO NOTHING;
            "#,
        )
        .execute(&pool)
        .await
        .context("restore the ordinary user role test fixture")?;

        Ok(pool)
    }

    #[tokio::test]
    async fn test_database_migrations() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("PostgreSQL test database setup must succeed");

        // 验证表是否创建成功
        let clients_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM clients")
            .fetch_one(&pool)
            .await
            .expect("clients table count query must succeed");
        assert_eq!(clients_count, 0);

        let refresh_tokens_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM refresh_tokens")
            .fetch_one(&pool)
            .await
            .expect("refresh_tokens table count query must succeed");
        assert_eq!(refresh_tokens_count, 0);

        let blacklisted_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blacklisted_tokens")
            .fetch_one(&pool)
            .await
            .expect("blacklisted_tokens table count query must succeed");
        assert_eq!(blacklisted_count, 0);
    }

    #[tokio::test]
    async fn test_existing_single_organization_data_migrates_to_explicit_scopes() {
        let _guard = DB_TEST_LOCK.lock().await;
        let configured_database_url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must be set for migration integration tests");
        let maintenance_url = database_url_for_name(&configured_database_url, "postgres")
            .expect("TEST_DATABASE_URL must be a valid PostgreSQL URL");
        let database_name = format!("keylo_legacy_{}", uuid::Uuid::new_v4().simple());
        let temporary_database_url =
            database_url_for_name(&configured_database_url, &database_name)
                .expect("Temporary database URL should be valid");

        let maintenance_pool = db::init_db_pool(&maintenance_url)
            .await
            .expect("TEST_DATABASE_URL credentials must create local Docker test databases");
        assert_legacy_test_database_name(&database_name);
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{database_name}\""
        )))
        .execute(&maintenance_pool)
        .await
        .expect("Temporary legacy migration database should be created");
        maintenance_pool.close().await;

        let pool = db::init_db_pool(&temporary_database_url)
            .await
            .expect("Temporary legacy migration database should be reachable");
        let result: anyhow::Result<()> = async {
            migrations_before(PRINCIPAL_RESOURCE_MIGRATION_VERSION)
                .run(&pool)
                .await?;

            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, active)
                 VALUES
                    ('legacy-internal-user', 'legacy-internal', 'legacy-internal@example.test', 'hash', TRUE),
                    ('legacy-external-user', 'legacy-external', 'legacy-external@example.test', 'hash', TRUE)",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO roles (id, name, description)
                 VALUES ('legacy-super-admin-role', 'super_admin', 'Historical platform operator')",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO permissions (id, name, description)
                 VALUES ('legacy-admin-full', 'admin.full', 'Historical platform authority')",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_id)
                 VALUES ('legacy-super-admin-role', 'legacy-admin-full')",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO user_roles (user_id, role_id)
                 VALUES ('legacy-internal-user', 'legacy-super-admin-role')",
            )
            .execute(&pool)
            .await?;

            migrations_before(ORGANIZATION_DOMAIN_MIGRATION_VERSION)
                .run(&pool)
                .await?;
            sqlx::query(
                "INSERT INTO resources
                    (id, app, resource_type, code, name, display_order, metadata, version)
                 VALUES
                    ('legacy-platform-resource', 'legacy-app', 'menu', 'dashboard',
                     'Historical platform resource', 0, '{}'::jsonb, 1)",
            )
            .execute(&pool)
            .await?;

            db::run_migrations(&pool).await?;

            let internal_user_class: String =
                sqlx::query_scalar("SELECT user_class FROM users WHERE id = 'legacy-internal-user'")
                    .fetch_one(&pool)
                    .await?;
            anyhow::ensure!(
                internal_user_class == keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
                "historical platform operator must become an internal employee"
            );
            let external_user_class: String =
                sqlx::query_scalar("SELECT user_class FROM users WHERE id = 'legacy-external-user'")
                    .fetch_one(&pool)
                    .await?;
            anyhow::ensure!(
                external_user_class == keylo::models::USER_CLASS_EXTERNAL_CUSTOMER,
                "historical non-operator must become an external customer"
            );
            let internal_membership_status: Option<String> = sqlx::query_scalar(
                "SELECT membership.status
                 FROM organization_memberships AS membership
                 INNER JOIN principals AS principal ON principal.id = membership.principal_id
                 WHERE membership.organization_id = 'org-internal'
                   AND principal.ref_id = 'legacy-internal-user'",
            )
            .fetch_optional(&pool)
            .await?;
            anyhow::ensure!(
                internal_membership_status.as_deref() == Some("active"),
                "historical platform operator must gain an active internal membership"
            );
            let external_membership_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)
                 FROM organization_memberships AS membership
                 INNER JOIN principals AS principal ON principal.id = membership.principal_id
                 WHERE principal.ref_id = 'legacy-external-user'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                external_membership_count == 0,
                "historical external customer must not receive an implicit organization membership"
            );
            let role_scope: String = sqlx::query_scalar(
                "SELECT scope FROM roles WHERE id = 'legacy-super-admin-role'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                role_scope == "platform",
                "historical role must retain explicit platform scope"
            );
            let resource_organization_id: Option<String> = sqlx::query_scalar(
                "SELECT organization_id FROM resources WHERE id = 'legacy-platform-resource'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                resource_organization_id.is_none(),
                "historical resource must remain explicitly platform-scoped"
            );
            let unmapped_user_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)
                 FROM users
                 WHERE user_class IS NULL
                    OR user_class NOT IN ('internal_employee', 'external_customer')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                unmapped_user_count == 0,
                "organization migration must classify every historical user"
            );

            db::run_migrations(&pool).await?;
            let status = db::migration_status(&pool).await?;
            anyhow::ensure!(
                status.current && status.applied == status.expected,
                "repeat migration must preserve a current SQLx ledger"
            );
            let internal_organization_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM organizations WHERE id = 'org-internal'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                internal_organization_count == 1,
                "repeat migration must not duplicate the internal organization"
            );
            let internal_membership_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)
                 FROM organization_memberships AS membership
                 INNER JOIN principals AS principal ON principal.id = membership.principal_id
                 WHERE membership.organization_id = 'org-internal'
                   AND principal.ref_id = 'legacy-internal-user'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                internal_membership_count == 1,
                "repeat migration must not duplicate the internal membership"
            );

            Ok(())
        }
        .await;

        pool.close().await;
        let cleanup_result = drop_temporary_database(&maintenance_url, &database_name).await;
        result.expect("Historical single-organization data should migrate safely");
        cleanup_result.expect("Temporary legacy migration database should be removed");
    }

    /// Verify the exact v2.1.2 migration prefix, existing MFA state, and a
    /// same-cluster PostgreSQL snapshot restore before upgrading to v2.2.0.
    /// All databases are uniquely generated fixtures; no production data is used.
    #[tokio::test]
    async fn test_v2_1_2_mfa_database_upgrade_and_snapshot_restore() {
        let _guard = DB_TEST_LOCK.lock().await;
        const MFA_GENERATION_MIGRATION: i64 = 20261107100000;
        const OLD_MIGRATION_COUNT: usize = 44;
        const ENABLED_USER: &str = "release-fixture-enabled";
        const PENDING_USER: &str = "release-fixture-pending";
        let configured_url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must be set for release migration tests");
        let maintenance_url = database_url_for_name(&configured_url, "postgres")
            .expect("TEST_DATABASE_URL must be a valid PostgreSQL URL");
        let names = std::array::from_fn::<_, 3, _>(|_| {
            format!("keylo_legacy_{}", uuid::Uuid::new_v4().simple())
        });
        for name in &names {
            assert_legacy_test_database_name(name);
        }
        let [source, snapshot, restored] = &names;
        let maintenance = db::init_db_pool(&maintenance_url)
            .await
            .expect("Local Docker PostgreSQL maintenance connection must succeed");

        let result: anyhow::Result<()> = async {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{source}\"")))
                .execute(&maintenance)
                .await?;
            let source_url = database_url_for_name(&configured_url, source)?;
            let pool = db::init_db_pool(&source_url).await?;
            let legacy = migrations_before(MFA_GENERATION_MIGRATION);
            anyhow::ensure!(legacy.iter().count() == OLD_MIGRATION_COUNT);
            legacy.run(&pool).await?;

            let key = b"01234567890123456789012345678901";
            let enabled_seed = keylo::models::generate_totp_seed();
            let pending_seed = keylo::models::generate_totp_seed();
            let enabled_ciphertext =
                keylo::models::encrypt_totp_seed(&enabled_seed, key).map_err(anyhow::Error::msg)?;
            let pending_ciphertext =
                keylo::models::encrypt_totp_seed(&pending_seed, key).map_err(anyhow::Error::msg)?;
            for user_id in [ENABLED_USER, PENDING_USER] {
                sqlx::query(
                    "INSERT INTO users (id, username, email, active, user_class)
                     VALUES ($1, $1, $2, TRUE, 'external_customer')",
                )
                .bind(user_id)
                .bind(format!("{user_id}@example.test"))
                .execute(&pool)
                .await?;
            }
            sqlx::query(
                "INSERT INTO mfa_totp_credentials
                    (user_id, encrypted_seed, enabled_at, last_verified_step)
                 VALUES ($1, $2, TIMESTAMP '2026-09-01 00:00:00', 123456),
                        ($3, $4, NULL, NULL)",
            )
            .bind(ENABLED_USER)
            .bind(&enabled_ciphertext)
            .bind(PENDING_USER)
            .bind(&pending_ciphertext)
            .execute(&pool)
            .await?;

            let codes = keylo::models::generate_recovery_codes();
            let used_code = &codes[0];
            let unused_code = &codes[1];
            for (id, code, used) in [
                ("release-fixture-used", used_code, true),
                ("release-fixture-unused", unused_code, false),
            ] {
                let normalized = keylo::models::normalize_recovery_code(code)
                    .context("generated recovery code must be valid")?;
                let hash = bcrypt::hash(normalized, 4)?;
                sqlx::query(
                    "INSERT INTO mfa_recovery_codes (id, user_id, code_hash, used_at)
                     VALUES ($1, $2, $3, CASE WHEN $4 THEN NOW() ELSE NULL END)",
                )
                .bind(id)
                .bind(ENABLED_USER)
                .bind(hash)
                .bind(used)
                .execute(&pool)
                .await?;
            }

            async fn check_legacy_schema(pool: &PgPool) -> anyhow::Result<()> {
                let status = db::migration_status(pool).await?;
                anyhow::ensure!(status.applied == OLD_MIGRATION_COUNT && !status.current);
                let has_generation: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_schema = 'public'
                       AND table_name = 'mfa_totp_credentials'
                       AND column_name = 'enrollment_version')",
                )
                .fetch_one(pool)
                .await?;
                anyhow::ensure!(!has_generation);
                Ok(())
            }

            async fn check_legacy_mfa(
                pool: &PgPool,
                enabled_ciphertext: &str,
                pending_ciphertext: &str,
            ) -> anyhow::Result<()> {
                let enabled: (String, bool, Option<i64>) = sqlx::query_as(
                    "SELECT encrypted_seed, enabled_at IS NOT NULL, last_verified_step
                     FROM mfa_totp_credentials WHERE user_id = $1",
                )
                .bind(ENABLED_USER)
                .fetch_one(pool)
                .await?;
                let pending: (String, bool, Option<i64>) = sqlx::query_as(
                    "SELECT encrypted_seed, enabled_at IS NOT NULL, last_verified_step
                     FROM mfa_totp_credentials WHERE user_id = $1",
                )
                .bind(PENDING_USER)
                .fetch_one(pool)
                .await?;
                anyhow::ensure!(
                    enabled.0 == enabled_ciphertext && enabled.1 && enabled.2 == Some(123456),
                    "enabled MFA credential must survive upgrade or restore"
                );
                anyhow::ensure!(
                    pending.0 == pending_ciphertext && !pending.1 && pending.2.is_none(),
                    "pending MFA credential must survive upgrade or restore"
                );
                let recovery: (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COUNT(used_at)
                     FROM mfa_recovery_codes WHERE user_id = $1",
                )
                .bind(ENABLED_USER)
                .fetch_one(pool)
                .await?;
                anyhow::ensure!(recovery == (2, 1), "recovery-code usage must survive");
                Ok(())
            }

            check_legacy_schema(&pool).await?;
            check_legacy_mfa(&pool, &enabled_ciphertext, &pending_ciphertext).await?;
            pool.close().await;

            // PostgreSQL requires all connections to the template database to
            // be closed. The fixture is quiescent before copying its snapshot.
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE \"{snapshot}\" TEMPLATE \"{source}\""
            )))
            .execute(&maintenance)
            .await?;
            let pool = db::init_db_pool(&source_url).await?;
            db::run_migrations(&pool).await?;
            db::run_migrations(&pool).await?;
            let status = db::migration_status(&pool).await?;
            anyhow::ensure!(status.current && status.applied == status.expected);
            check_legacy_mfa(&pool, &enabled_ciphertext, &pending_ciphertext).await?;
            let enabled = db::get_totp_credential(&pool, ENABLED_USER)
                .await?
                .context("enabled MFA must be readable by the new code")?;
            let pending = db::get_totp_credential(&pool, PENDING_USER)
                .await?
                .context("pending MFA must be readable by the new code")?;
            anyhow::ensure!(enabled.enrollment_version == 0 && pending.enrollment_version == 0);
            anyhow::ensure!(
                keylo::models::decrypt_totp_seed(&enabled.encrypted_seed, key)
                    .map_err(anyhow::Error::msg)?
                    == enabled_seed
            );
            anyhow::ensure!(
                keylo::models::decrypt_totp_seed(&pending.encrypted_seed, key)
                    .map_err(anyhow::Error::msg)?
                    == pending_seed
            );
            anyhow::ensure!(
                !db::consume_recovery_code(&pool, ENABLED_USER, used_code).await?,
                "a previously consumed code must not become usable"
            );
            anyhow::ensure!(db::consume_recovery_code(&pool, ENABLED_USER, unused_code).await?);
            anyhow::ensure!(!db::consume_recovery_code(&pool, ENABLED_USER, unused_code).await?);
            anyhow::ensure!(
                db::save_pending_totp_credential_with_version(
                    &pool,
                    PENDING_USER,
                    &pending_ciphertext
                )
                .await?
                    == Some(1),
                "a legacy pending credential must support a new enrollment generation"
            );
            pool.close().await;

            // Restore the unchanged pre-upgrade snapshot into a separate
            // database, confirm its original schema/data, and upgrade it again.
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE \"{restored}\" TEMPLATE \"{snapshot}\""
            )))
            .execute(&maintenance)
            .await?;
            let restored_url = database_url_for_name(&configured_url, restored)?;
            let recovered = db::init_db_pool(&restored_url).await?;
            check_legacy_schema(&recovered).await?;
            check_legacy_mfa(&recovered, &enabled_ciphertext, &pending_ciphertext).await?;
            legacy.run(&recovered).await?;
            db::run_migrations(&recovered).await?;
            let status = db::migration_status(&recovered).await?;
            anyhow::ensure!(status.current && status.applied == status.expected);
            check_legacy_mfa(&recovered, &enabled_ciphertext, &pending_ciphertext).await?;
            anyhow::ensure!(
                db::get_totp_credential(&recovered, PENDING_USER)
                    .await?
                    .context("restored pending MFA must be readable")?
                    .enrollment_version
                    == 0
            );
            anyhow::ensure!(!db::consume_recovery_code(&recovered, ENABLED_USER, used_code).await?);
            anyhow::ensure!(
                db::consume_recovery_code(&recovered, ENABLED_USER, unused_code).await?
            );
            recovered.close().await;
            Ok(())
        }
        .await;

        maintenance.close().await;
        // Always attempt cleanup of all generated databases, even after a
        // failed assertion or migration. Never terminate unrelated sessions.
        let mut cleanup = Ok(());
        for name in names.iter().rev() {
            if let Err(error) = drop_temporary_database(&maintenance_url, name).await {
                cleanup = Err(error);
            }
        }
        result.expect("v2.1.2 MFA data must upgrade and restore safely");
        cleanup.expect("All isolated release migration databases must be removed");
    }

    #[tokio::test]
    async fn test_email_verification_is_idempotent_and_resets_on_email_change() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let user = db::create_user(
            &pool,
            "email-verification-user",
            "email-verification@example.test",
            Some("Password123!"),
        )
        .await
        .unwrap();
        assert!(!user.email_verified);

        assert!(
            db::mark_user_email_verified(&pool, &user.id, Some("identity_source:test"))
                .await
                .unwrap()
        );
        assert!(
            !db::mark_user_email_verified(&pool, &user.id, Some("identity_source:test"))
                .await
                .unwrap()
        );

        let verified = db::get_user_by_id(&pool, &user.id).await.unwrap().unwrap();
        assert!(verified.email_verified);

        let updated = db::update_user(
            &pool,
            &user.id,
            None,
            Some("changed-email@example.test"),
            None,
            None,
            Some("test-admin"),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!updated.email_verified);
    }

    #[tokio::test]
    async fn test_email_verification_tokens_are_hashed_single_use_and_revoked_on_email_change() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        let user = db::create_user(
            &pool,
            "email-token-user",
            "email-token@example.test",
            Some("Password123!"),
        )
        .await
        .unwrap();
        let first = db::issue_email_verification_token(&pool, &user.id, 900)
            .await
            .unwrap()
            .unwrap();
        let stored_hash: String =
            sqlx::query_scalar("SELECT token_hash FROM email_verification_tokens WHERE id = $1")
                .bind(&first.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_ne!(stored_hash, first.token);
        assert_eq!(stored_hash.len(), 64);

        let second = db::issue_email_verification_token(&pool, &user.id, 900)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            db::consume_email_verification_token(&pool, &first.token)
                .await
                .unwrap(),
            db::ConsumeEmailVerificationTokenResult::Invalid
        );
        assert_eq!(
            db::consume_email_verification_token(&pool, &second.token)
                .await
                .unwrap(),
            db::ConsumeEmailVerificationTokenResult::Verified {
                user_id: user.id.clone()
            }
        );
        assert_eq!(
            db::consume_email_verification_token(&pool, &second.token)
                .await
                .unwrap(),
            db::ConsumeEmailVerificationTokenResult::Invalid
        );

        let changed_user = db::create_user(
            &pool,
            "email-token-change-user",
            "email-token-change@example.test",
            Some("Password123!"),
        )
        .await
        .unwrap();
        let pending = db::issue_email_verification_token(&pool, &changed_user.id, 900)
            .await
            .unwrap()
            .unwrap();
        db::update_user(
            &pool,
            &changed_user.id,
            None,
            Some("email-token-changed@example.test"),
            None,
            None,
            Some("test-admin"),
        )
        .await
        .unwrap();
        assert_eq!(
            db::consume_email_verification_token(&pool, &pending.token)
                .await
                .unwrap(),
            db::ConsumeEmailVerificationTokenResult::Invalid
        );

        let reset_user = db::create_user(
            &pool,
            &format!("password-reset-token-user-{}", uuid::Uuid::new_v4()),
            &format!("password-reset-token-{}@example.test", uuid::Uuid::new_v4()),
            Some("Password123!"),
        )
        .await
        .unwrap();
        db::mark_user_email_verified(&pool, &reset_user.id, Some("test-admin"))
            .await
            .unwrap();
        let reset_token = db::issue_password_reset_token(&pool, &reset_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        db::update_user(
            &pool,
            &reset_user.id,
            None,
            Some("password-reset-token-changed@example.test"),
            None,
            None,
            Some("test-admin"),
        )
        .await
        .unwrap();
        assert_eq!(
            db::consume_password_reset_token(&pool, &reset_token.token, "ResetPassword#123")
                .await
                .unwrap(),
            db::ConsumePasswordResetTokenResult::Invalid
        );
        let reset_revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL
             FROM password_reset_tokens
             WHERE id = $1",
        )
        .bind(&reset_token.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(reset_revoked);
    }

    #[tokio::test]
    async fn test_password_changes_revoke_pending_reset_tokens() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        let update_user = db::create_user(
            &pool,
            "password-token-update-user",
            "password-token-update@example.test",
            Some("UpdateOld#123"),
        )
        .await
        .unwrap();
        db::mark_user_email_verified(&pool, &update_user.id, Some("test-admin"))
            .await
            .unwrap();
        let update_token = db::issue_password_reset_token(&pool, &update_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        db::update_user(
            &pool,
            &update_user.id,
            None,
            None,
            Some("UpdateNew#123"),
            None,
            Some("test-admin"),
        )
        .await
        .unwrap()
        .expect("Password update must find the synthetic user");
        assert_eq!(
            db::consume_password_reset_token(&pool, &update_token.token, "UpdateReset#123")
                .await
                .unwrap(),
            db::ConsumePasswordResetTokenResult::Invalid
        );
        let replacement_token = db::issue_password_reset_token(&pool, &update_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            db::consume_password_reset_token(&pool, &replacement_token.token, "UpdateReset#123")
                .await
                .unwrap(),
            db::ConsumePasswordResetTokenResult::Reset { .. }
        ));

        let reset_user = db::create_user(
            &pool,
            "password-token-reset-user",
            "password-token-reset@example.test",
            Some("ResetOld#123"),
        )
        .await
        .unwrap();
        db::mark_user_email_verified(&pool, &reset_user.id, Some("test-admin"))
            .await
            .unwrap();
        let reset_token = db::issue_password_reset_token(&pool, &reset_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        assert!(
            db::reset_user_password(&pool, &reset_user.id, "ResetNew#123", Some("test-admin"),)
                .await
                .unwrap()
        );
        assert_eq!(
            db::consume_password_reset_token(&pool, &reset_token.token, "ResetReset#123")
                .await
                .unwrap(),
            db::ConsumePasswordResetTokenResult::Invalid
        );

        let change_user = db::create_user(
            &pool,
            "password-token-change-user",
            "password-token-change@example.test",
            Some("ChangeOld#123"),
        )
        .await
        .unwrap();
        db::mark_user_email_verified(&pool, &change_user.id, Some("test-admin"))
            .await
            .unwrap();
        let change_token = db::issue_password_reset_token(&pool, &change_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        assert!(db::change_user_password(
            &pool,
            &change_user.id,
            "ChangeOld#123",
            "ChangeNew#123",
            Some("test-admin"),
        )
        .await
        .unwrap());
        assert_eq!(
            db::consume_password_reset_token(&pool, &change_token.token, "ChangeReset#123")
                .await
                .unwrap(),
            db::ConsumePasswordResetTokenResult::Invalid
        );

        let failed_user = db::create_user(
            &pool,
            "password-token-failed-user",
            "password-token-failed@example.test",
            Some("FailedOld#123"),
        )
        .await
        .unwrap();
        db::mark_user_email_verified(&pool, &failed_user.id, Some("test-admin"))
            .await
            .unwrap();
        let failed_token = db::issue_password_reset_token(&pool, &failed_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        assert!(!db::change_user_password(
            &pool,
            &failed_user.id,
            "WrongCurrent#123",
            "FailedNew#123",
            Some("test-admin"),
        )
        .await
        .unwrap());
        assert!(matches!(
            db::consume_password_reset_token(&pool, &failed_token.token, "FailedReset#123")
                .await
                .unwrap(),
            db::ConsumePasswordResetTokenResult::Reset { .. }
        ));

        let concurrent_user = db::create_user(
            &pool,
            "password-token-concurrent-user",
            "password-token-concurrent@example.test",
            Some("ConcurrentOld#123"),
        )
        .await
        .unwrap();
        db::mark_user_email_verified(&pool, &concurrent_user.id, Some("test-admin"))
            .await
            .unwrap();
        let concurrent_token = db::issue_password_reset_token(&pool, &concurrent_user.email, 900)
            .await
            .unwrap()
            .unwrap();
        let (change_result, reset_result) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::join!(
                    db::change_user_password(
                        &pool,
                        &concurrent_user.id,
                        "ConcurrentOld#123",
                        "ConcurrentNew#123",
                        Some("test-admin"),
                    ),
                    db::consume_password_reset_token(
                        &pool,
                        &concurrent_token.token,
                        "ConcurrentReset#123",
                    ),
                )
            })
            .await
            .expect("Concurrent password mutation and recovery consumption must not deadlock");
        assert!(change_result.is_ok());
        assert!(reset_result.is_ok());
        let change_succeeded = change_result.unwrap();
        let reset_succeeded = matches!(
            reset_result.unwrap(),
            db::ConsumePasswordResetTokenResult::Reset { .. }
        );
        assert_eq!(change_succeeded, !reset_succeeded);
    }

    async fn mfa_recovery_hashes(pool: &PgPool, user_id: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT code_hash FROM mfa_recovery_codes WHERE user_id = $1 ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_mfa_enrollment_generation_interleavings_and_atomic_recovery_codes() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db().await.expect("PostgreSQL fixture");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user = db::create_user(
            &pool,
            &format!("mfa-generation-{suffix}"),
            &format!("mfa-generation-{suffix}@example.test"),
            None,
        )
        .await
        .unwrap();
        let fixture_key = b"01234567890123456789012345678901";
        let encrypted_seed = || {
            keylo::models::encrypt_totp_seed(&keylo::models::generate_totp_seed(), fixture_key)
                .unwrap()
        };
        let seed_a = encrypted_seed();
        let seed_b = encrypted_seed();
        let seed_c = encrypted_seed();
        let late_seed = encrypted_seed();
        let stale_codes = keylo::models::generate_recovery_codes();
        let fresh_codes = keylo::models::generate_recovery_codes();

        let version_a = db::save_pending_totp_credential_with_version(&pool, &user.id, &seed_a)
            .await
            .unwrap()
            .unwrap();

        // Coordinate the exact request interleaving: confirmation reads A,
        // a second enrollment commits B, and only then confirmation attempts
        // its conditional write using the previously observed credential.
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let (replaced_tx, replaced_rx) = tokio::sync::oneshot::channel();
        let (stale_confirmed, version_b) =
            tokio::time::timeout(std::time::Duration::from_secs(120), async {
                tokio::join!(
                    async {
                        let observed = db::get_totp_credential(&pool, &user.id)
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(observed.enrollment_version, version_a);
                        observed_tx.send(()).unwrap();
                        replaced_rx.await.unwrap();
                        db::enable_totp_credential_with_recovery_codes(
                            &pool,
                            &user.id,
                            100,
                            observed.enrollment_version,
                            &observed.encrypted_seed,
                            &stale_codes,
                        )
                        .await
                        .unwrap()
                    },
                    async {
                        observed_rx.await.unwrap();
                        let version =
                            db::save_pending_totp_credential_with_version(&pool, &user.id, &seed_b)
                                .await
                                .unwrap()
                                .unwrap();
                        replaced_tx.send(()).unwrap();
                        version
                    },
                )
            })
            .await
            .expect("Enrollment replacement and confirmation must complete");
        assert!(!stale_confirmed, "Confirmation of A must not enable B");
        assert_ne!(version_a, version_b);
        let pending = db::get_totp_credential(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.encrypted_seed, seed_b);
        assert!(pending.enabled_at.is_none());
        assert!(mfa_recovery_hashes(&pool, &user.id).await.is_empty());

        // Reset and re-enroll can reuse the initial numerical version. The
        // observed encrypted seed must also match, preventing an ABA race.
        assert!(db::delete_totp_credential(&pool, &user.id).await.unwrap());
        let version_c = db::save_pending_totp_credential_with_version(&pool, &user.id, &seed_c)
            .await
            .unwrap()
            .unwrap();
        assert!(!db::enable_totp_credential_with_recovery_codes(
            &pool,
            &user.id,
            101,
            version_a,
            &seed_a,
            &stale_codes,
        )
        .await
        .unwrap());
        let pending = db::get_totp_credential(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.encrypted_seed, seed_c);
        assert!(pending.enabled_at.is_none());
        assert!(mfa_recovery_hashes(&pool, &user.id).await.is_empty());

        // Inject a database write failure only for the synthetic test user.
        // Validate the UUID before constructing the test-only DDL, and remove
        // the constraint before making assertions about the failed operation.
        let fixture_user = uuid::Uuid::parse_str(&user.id).unwrap();
        let constraint = format!("mfa_recovery_fixture_{}", uuid::Uuid::new_v4().simple());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE mfa_recovery_codes ADD CONSTRAINT {constraint}
             CHECK (user_id <> '{fixture_user}')"
        )))
        .execute(&pool)
        .await
        .unwrap();
        let failed = db::enable_totp_credential_with_recovery_codes(
            &pool,
            &user.id,
            102,
            version_c,
            &seed_c,
            &fresh_codes,
        )
        .await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE mfa_recovery_codes DROP CONSTRAINT {constraint}"
        )))
        .execute(&pool)
        .await
        .unwrap();
        assert!(failed.is_err(), "Recovery write failure must propagate");
        let pending = db::get_totp_credential(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.enrollment_version, version_c);
        assert_eq!(pending.encrypted_seed, seed_c);
        assert!(pending.enabled_at.is_none());
        assert!(pending.last_verified_step.is_none());
        assert!(mfa_recovery_hashes(&pool, &user.id).await.is_empty());

        // A prepare request has observed the pending row, but waits until the
        // real confirmation transaction commits before attempting replacement.
        let (prepared_tx, prepared_rx) = tokio::sync::oneshot::channel();
        let (enabled_tx, enabled_rx) = tokio::sync::oneshot::channel();
        let (late_version, original_hashes) =
            tokio::time::timeout(std::time::Duration::from_secs(120), async {
                tokio::join!(
                    async {
                        let observed = db::get_totp_credential(&pool, &user.id)
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(observed.enabled_at.is_none());
                        prepared_tx.send(()).unwrap();
                        enabled_rx.await.unwrap();
                        db::save_pending_totp_credential_with_version(&pool, &user.id, &late_seed)
                            .await
                            .unwrap()
                    },
                    async {
                        prepared_rx.await.unwrap();
                        assert!(db::enable_totp_credential_with_recovery_codes(
                            &pool,
                            &user.id,
                            103,
                            version_c,
                            &seed_c,
                            &fresh_codes,
                        )
                        .await
                        .unwrap());
                        let hashes = mfa_recovery_hashes(&pool, &user.id).await;
                        enabled_tx.send(()).unwrap();
                        hashes
                    },
                )
            })
            .await
            .expect("Confirmation and delayed prepare must complete");
        assert!(
            late_version.is_none(),
            "Delayed prepare must not overwrite enabled factor"
        );
        let enabled = db::get_totp_credential(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(enabled.enrollment_version, version_c);
        assert_eq!(enabled.encrypted_seed, seed_c);
        assert!(enabled.enabled_at.is_some());
        assert_eq!(enabled.last_verified_step, Some(103));
        assert_eq!(original_hashes.len(), keylo::models::RECOVERY_CODE_COUNT);
        assert_eq!(mfa_recovery_hashes(&pool, &user.id).await, original_hashes);
        assert!(db::consume_recovery_code(&pool, &user.id, &fresh_codes[0])
            .await
            .unwrap());
        assert!(!db::consume_recovery_code(&pool, &user.id, &fresh_codes[0])
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_organization_domain_tracks_explicit_human_classes_and_memberships() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("customer-{suffix}"),
            "Customer organization",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization");
        assert_eq!(organization.status, "active");

        let user = db::create_user(
            &pool,
            &format!("customer-user-{suffix}"),
            &format!("customer-user-{suffix}@example.test"),
            Some("CustomerUser#123"),
        )
        .await
        .expect("Failed to create user");
        assert_eq!(user.user_class, keylo::models::USER_CLASS_EXTERNAL_CUSTOMER);

        let external_principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .expect("Failed to resolve external user principal")
            .expect("External user principal should exist");
        assert!(db::upsert_organization_membership(
            &pool,
            "org-internal",
            &external_principal.id,
            "active",
            Some("test-admin"),
            None,
        )
        .await
        .is_err());
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &external_principal.id,
            "active",
            Some("test-admin"),
            None,
        )
        .await
        .expect("External customer should join a customer organization");
        let customer_role = db::create_organization_role(
            &pool,
            &format!("customer-member-{suffix}"),
            Some("Customer organization member role"),
            "user",
        )
        .await
        .expect("Failed to create customer organization role");
        db::assign_organization_role(
            &pool,
            &organization.id,
            &external_principal.id,
            &customer_role.id,
            Some("test-admin"),
        )
        .await
        .expect("External customer should receive organization role");

        let user = db::set_user_class(
            &pool,
            &user.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("test-admin"),
        )
        .await
        .expect("Failed to set user class")
        .expect("User should exist");
        assert_eq!(user.user_class, keylo::models::USER_CLASS_INTERNAL_EMPLOYEE);

        let principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .expect("Failed to resolve user principal")
            .expect("User principal should exist");
        let membership = db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            Some("test-admin"),
            None,
        )
        .await
        .expect("Failed to create organization membership");
        assert_eq!(membership.status, "active");

        let role = db::create_organization_role(
            &pool,
            &format!("organization-member-{suffix}"),
            Some("Organization member role"),
            "user",
        )
        .await
        .expect("Failed to create user role");
        let binding = db::assign_organization_role(
            &pool,
            &organization.id,
            &principal.id,
            &role.id,
            Some("test-admin"),
        )
        .await
        .expect("Failed to bind organization role");
        assert_eq!(binding.scope, "organization");

        let platform_role = db::create_role_with_options(
            &pool,
            &format!("platform-role-{suffix}"),
            Some("Platform role must not be tenant-bound"),
            "user",
            false,
        )
        .await
        .expect("Failed to create platform role");
        assert!(db::assign_organization_role(
            &pool,
            &organization.id,
            &principal.id,
            &platform_role.id,
            Some("test-admin"),
        )
        .await
        .is_err());
        assert!(sqlx::query(
            "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id, scope) VALUES ($1, $2, $3, 'organization')",
        )
        .bind(&organization.id)
        .bind(&principal.id)
        .bind(&platform_role.id)
        .execute(&pool)
        .await
        .is_err());

        let bindings = db::get_organization_role_bindings(&pool, &organization.id, &principal.id)
            .await
            .expect("Failed to list organization role bindings");
        assert_eq!(bindings.len(), 2);
        assert!(bindings
            .iter()
            .any(|binding| binding.role_id == customer_role.id));
        assert!(bindings.iter().any(|binding| binding.role_id == role.id));

        let disabled = db::set_organization_status(&pool, &organization.id, "disabled")
            .await
            .expect("Failed to disable organization")
            .expect("Organization should exist");
        assert_eq!(disabled.previous_status, "active");
        assert_eq!(disabled.organization.status, "disabled");
        assert!(db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            Some("test-admin"),
            None,
        )
        .await
        .is_err());
        assert!(db::assign_organization_role(
            &pool,
            &organization.id,
            &principal.id,
            &role.id,
            Some("test-admin"),
        )
        .await
        .is_err());
    }

    /// Keeps a tenant refresh token bound to the organization recorded with its
    /// session. A mismatched signed claim must not consume, rotate, or revoke a
    /// still-valid session, while an inactive live context must fail closed even
    /// when its session row has not been revoked by the lifecycle writer yet.
    #[tokio::test]
    async fn test_organization_refresh_session_scope_mismatch_preserves_session() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("refresh-scope-{suffix}"),
            "Refresh scope organization",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create refresh-scope organization");
        let user = db::create_user(
            &pool,
            &format!("refresh-scope-user-{suffix}"),
            &format!("refresh-scope-user-{suffix}@example.test"),
            Some("RefreshScope#123"),
        )
        .await
        .expect("Failed to create refresh-scope user");
        let principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .expect("Failed to resolve refresh-scope principal")
            .expect("Refresh-scope principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            None,
            None,
        )
        .await
        .expect("Failed to activate refresh-scope membership");

        let session_id = format!("refresh-scope-session-{suffix}");
        let refresh_token_id = format!("refresh-scope-token-{suffix}");
        let refresh_token = format!("refresh-scope-raw-token-{suffix}");
        db::create_refresh_session(
            &pool,
            db::CreateRefreshSessionParams {
                session_id: &session_id,
                principal_id: &principal.id,
                client_id: "user:refresh-scope-test",
                organization_id: Some(&organization.id),
                refresh_token_id: &refresh_token_id,
                refresh_token: &refresh_token,
                access_jti: "refresh-scope-access-jti",
                login_ip: None,
                user_agent: None,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .expect("Failed to create organization-scoped refresh session");

        let mismatch = db::consume_and_rotate_refresh_session(
            &pool,
            &refresh_token,
            Some("different-organization"),
            "mismatched-refresh-token-id",
            "mismatched-refresh-token",
            "mismatched-access-jti",
        )
        .await
        .expect("Scope mismatch query should complete");
        assert_eq!(
            mismatch,
            db::ConsumeRefreshSessionResult::OrganizationScopeMismatch
        );

        let sessions = db::list_refresh_sessions_in_organization(
            &pool,
            Some(&organization.id),
            true,
            Some(&principal.id),
            None,
            None,
            10,
            0,
        )
        .await
        .expect("Failed to list organization refresh sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, session_id);
        assert_eq!(
            sessions[0].organization_id.as_deref(),
            Some(organization.id.as_str())
        );
        assert!(sessions[0].rotated_at.is_none());
        assert!(sessions[0].revoked_at.is_none());

        // Model a committed lifecycle change without relying on the separate
        // revocation write; rotation must independently re-check the live rows.
        sqlx::query(
            "UPDATE organization_memberships SET status = 'suspended', updated_at = NOW() WHERE organization_id = $1 AND principal_id = $2",
        )
        .bind(&organization.id)
        .bind(&principal.id)
        .execute(&pool)
        .await
        .expect("Failed to suspend refresh-scope membership");
        let inactive_context = db::consume_and_rotate_refresh_session(
            &pool,
            &refresh_token,
            Some(&organization.id),
            "inactive-refresh-token-id",
            "inactive-refresh-token",
            "inactive-access-jti",
        )
        .await
        .expect("Inactive organization context query should complete");
        assert_eq!(
            inactive_context,
            db::ConsumeRefreshSessionResult::OrganizationContextInactive
        );
        let revoked = db::list_refresh_sessions_in_organization(
            &pool,
            Some(&organization.id),
            true,
            Some(&principal.id),
            None,
            None,
            10,
            0,
        )
        .await
        .expect("Failed to list inactive organization sessions");
        assert_eq!(
            revoked[0].revoke_reason.as_deref(),
            Some("organization_context_inactive")
        );

        sqlx::query(
            "UPDATE organization_memberships SET status = 'active', updated_at = NOW() WHERE organization_id = $1 AND principal_id = $2",
        )
        .bind(&organization.id)
        .bind(&principal.id)
        .execute(&pool)
        .await
        .expect("Failed to reactivate refresh-scope membership");
        let second_session_id = format!("refresh-scope-session-second-{suffix}");
        let second_refresh_token_id = format!("refresh-scope-token-second-{suffix}");
        let second_refresh_token = format!("refresh-scope-raw-token-second-{suffix}");
        db::create_refresh_session(
            &pool,
            db::CreateRefreshSessionParams {
                session_id: &second_session_id,
                principal_id: &principal.id,
                client_id: "user:refresh-scope-test",
                organization_id: Some(&organization.id),
                refresh_token_id: &second_refresh_token_id,
                refresh_token: &second_refresh_token,
                access_jti: "refresh-scope-access-jti-second",
                login_ip: None,
                user_agent: None,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .expect("Failed to create second organization-scoped refresh session");
        let consumed = db::consume_and_rotate_refresh_session(
            &pool,
            &second_refresh_token,
            Some(&organization.id),
            "matching-refresh-token-id-second",
            "matching-refresh-token-second",
            "matching-access-jti-second",
        )
        .await
        .expect("Matching organization refresh should rotate");
        assert!(matches!(
            consumed,
            db::ConsumeRefreshSessionResult::Consumed(ref session)
                if session.session_id == second_session_id
                    && session.organization_id.as_deref() == Some(organization.id.as_str())
        ));
    }

    /// Verifies the database constraints that keep tenant resource identities
    /// reusable across organizations but never allow a cross-scope tree edge.
    #[tokio::test]
    async fn test_organization_resources_are_isolated_by_scope() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization_a = db::create_organization(
            &pool,
            &format!("resource-a-{suffix}"),
            "Resource organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("resource-b-{suffix}"),
            "Resource organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization B");
        let code = format!("shared-resource-{suffix}");
        let platform_resource = db::create_resource(
            &pool,
            db::CreateResourceParams {
                app: "scope-test",
                resource_type: "menu",
                code: &code,
                name: "Platform resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: &[],
            },
        )
        .await
        .expect("Failed to create platform resource");
        let organization_a_resource = db::create_resource_in_organization(
            &pool,
            Some(&organization_a.id),
            db::CreateResourceParams {
                app: "scope-test",
                resource_type: "menu",
                code: &code,
                name: "Organization A resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: &[],
            },
        )
        .await
        .expect("Failed to create organization A resource");
        let organization_b_resource = db::create_resource_in_organization(
            &pool,
            Some(&organization_b.id),
            db::CreateResourceParams {
                app: "scope-test",
                resource_type: "menu",
                code: &code,
                name: "Organization B resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: &[],
            },
        )
        .await
        .expect("Failed to create organization B resource");
        assert_eq!(platform_resource.organization_id, None);
        assert_eq!(
            organization_a_resource.organization_id.as_deref(),
            Some(organization_a.id.as_str())
        );
        assert_eq!(
            organization_b_resource.organization_id.as_deref(),
            Some(organization_b.id.as_str())
        );

        let tenant_resources = db::list_resources_for_admin(
            &pool,
            Some(&organization_a.id),
            Some("scope-test"),
            Some("menu"),
            None,
        )
        .await
        .expect("Failed to list organization A resources");
        assert_eq!(tenant_resources.len(), 1);
        assert_eq!(tenant_resources[0].id, organization_a_resource.id);

        let cross_scope_child = db::create_resource_in_organization(
            &pool,
            Some(&organization_a.id),
            db::CreateResourceParams {
                app: "scope-test",
                resource_type: "menu",
                code: &format!("cross-scope-child-{suffix}"),
                name: "Cross scope child",
                parent_id: Some(&platform_resource.id),
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: &[],
            },
        )
        .await;
        assert!(cross_scope_child.is_err());
    }

    /// Verifies that every service client has one immutable authorization boundary.
    #[tokio::test]
    async fn test_service_clients_have_explicit_organization_scopes() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("service-scope-{suffix}"),
            "Service scope organization",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create service scope organization");
        let organization_service_id = format!("service-scope-org-{suffix}");
        let platform_service_id = format!("service-scope-platform-{suffix}");
        let scopes = vec!["read".to_string()];
        let audiences = vec!["admin-backend".to_string()];

        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &organization_service_id,
                service_secret: "ServiceScopeOrganization#123",
                name: "Organization service",
                description: None,
                organization_id: Some(&organization.id),
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
                integration_type: "job",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .expect("Failed to create organization-scoped service client");
        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &platform_service_id,
                service_secret: "ServiceScopePlatform#123",
                name: "Platform service",
                description: None,
                organization_id: None,
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
                integration_type: "job",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .expect("Failed to create platform-scoped service client");

        let organization_client = db::get_service_client(&pool, &organization_service_id)
            .await
            .expect("Failed to load organization service client")
            .expect("Organization service client should exist");
        assert_eq!(organization_client.scope_kind, "organization");
        assert_eq!(
            organization_client.organization_id.as_deref(),
            Some(organization.id.as_str())
        );
        let platform_client = db::get_service_client(&pool, &platform_service_id)
            .await
            .expect("Failed to load platform service client")
            .expect("Platform service client should exist");
        assert_eq!(platform_client.scope_kind, "platform");
        assert!(platform_client.organization_id.is_none());

        let organization_principal =
            db::get_principal_by_ref(&pool, "service", &organization_service_id)
                .await
                .expect("Failed to load organization service principal")
                .expect("Organization service principal should exist");
        assert!(db::get_active_organization_membership(
            &pool,
            &organization.id,
            &organization_principal.id,
        )
        .await
        .expect("Failed to load organization service membership")
        .is_some());
        assert!(db::service_token_context_is_active(
            &pool,
            &organization_service_id,
            Some(&organization_principal.id),
            Some(&organization.id),
        )
        .await
        .expect("Failed to validate organization service token context"));
        assert!(!db::service_token_context_is_active(
            &pool,
            &organization_service_id,
            Some(&organization_principal.id),
            None,
        )
        .await
        .expect("Failed to reject a mismatched platform token context"));

        assert!(sqlx::query(
            "UPDATE service_clients SET scope_kind = 'platform', organization_id = NULL WHERE service_id = $1",
        )
        .bind(&organization_service_id)
        .execute(&pool)
        .await
        .is_err());

        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &organization_principal.id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend organization service membership");
        assert!(!db::service_token_context_is_active(
            &pool,
            &organization_service_id,
            Some(&organization_principal.id),
            Some(&organization.id),
        )
        .await
        .expect("Failed to reject a suspended organization service"));

        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &organization_principal.id,
            "active",
            None,
            None,
        )
        .await
        .expect("Failed to reactivate organization service membership");
        db::set_organization_status(&pool, &organization.id, "disabled")
            .await
            .expect("Failed to disable organization service context")
            .expect("Organization service context should exist");
        assert!(!db::service_token_context_is_active(
            &pool,
            &organization_service_id,
            Some(&organization_principal.id),
            Some(&organization.id),
        )
        .await
        .expect("Failed to reject a disabled organization service"));
    }

    /// Verifies that device keys keep one tenant boundary and fail closed as it changes.
    #[tokio::test]
    async fn test_device_machine_credentials_are_scoped_hashed_and_live() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization_a = db::create_organization(
            &pool,
            &format!("machine-a-{suffix}"),
            "Machine organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create machine organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("machine-b-{suffix}"),
            "Machine organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create machine organization B");
        let device = db::create_device(
            &pool,
            db::CreateDeviceParams {
                device_id: &format!("edge-{suffix}"),
                display_name: "Warehouse edge agent",
                organization_id: Some(&organization_a.id),
            },
        )
        .await
        .expect("Failed to create organization-scoped device");
        assert_eq!(device.scope_kind, "organization");
        assert_eq!(
            device.organization_id.as_deref(),
            Some(organization_a.id.as_str())
        );
        assert!(db::get_active_organization_membership(
            &pool,
            &organization_a.id,
            &device.principal_id,
        )
        .await
        .expect("Failed to query device membership")
        .is_some());

        let scopes = vec![keylo::models::MACHINE_AUTHORIZATION_SCOPE.to_string()];
        let audiences = vec![keylo::models::MACHINE_AUTHORIZATION_AUDIENCE.to_string()];
        let created = db::create_machine_credential(
            &pool,
            db::CreateMachineCredentialParams {
                principal_id: &device.principal_id,
                organization_id: Some(&organization_a.id),
                created_by_principal_id: None,
                expires_at: None,
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
            },
        )
        .await
        .expect("Failed to create device API key");
        assert!(created.api_key.starts_with("keylo."));
        let secret_hash: String =
            sqlx::query_scalar("SELECT secret_hash FROM machine_credentials WHERE key_id = $1")
                .bind(&created.credential.key_id)
                .fetch_one(&pool)
                .await
                .expect("Failed to read persisted API key hash");
        assert_ne!(
            secret_hash, created.api_key,
            "Raw API key must never be persisted"
        );

        let verified = db::verify_machine_credential(
            &pool,
            &created.api_key,
            keylo::models::MACHINE_AUTHORIZATION_SCOPE,
            keylo::models::MACHINE_AUTHORIZATION_AUDIENCE,
        )
        .await
        .expect("Failed to verify device API key");
        let db::MachineCredentialVerification::Authorized(context) = verified else {
            panic!("Active API key should verify");
        };
        assert_eq!(context.principal.id, device.principal_id);
        assert_eq!(
            context.credential.organization_id.as_deref(),
            Some(organization_a.id.as_str())
        );
        assert!(context.credential.last_used_at.is_some());
        assert!(matches!(
            db::verify_machine_credential(
                &pool,
                &created.api_key,
                "other_scope",
                keylo::models::MACHINE_AUTHORIZATION_AUDIENCE,
            )
            .await
            .expect("Mismatched scope verification should complete"),
            db::MachineCredentialVerification::Invalid
        ));

        let expired = db::create_machine_credential(
            &pool,
            db::CreateMachineCredentialParams {
                principal_id: &device.principal_id,
                organization_id: Some(&organization_a.id),
                created_by_principal_id: None,
                expires_at: Some(chrono::Utc::now().naive_utc() - chrono::Duration::seconds(1)),
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
            },
        )
        .await
        .expect("Failed to create expired API key fixture");
        assert!(matches!(
            db::verify_machine_credential(
                &pool,
                &expired.api_key,
                keylo::models::MACHINE_AUTHORIZATION_SCOPE,
                keylo::models::MACHINE_AUTHORIZATION_AUDIENCE,
            )
            .await
            .expect("Expired credential verification should complete"),
            db::MachineCredentialVerification::Invalid
        ));

        let service_id = format!("machine-service-{suffix}");
        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &service_id,
                service_secret: "MachineService#123",
                name: "Machine API key service",
                description: None,
                organization_id: Some(&organization_a.id),
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
                integration_type: "job",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .expect("Failed to create service API key fixture");
        let service_principal = db::get_principal_by_ref(&pool, "service", &service_id)
            .await
            .expect("Failed to load service API key Principal")
            .expect("Service API key Principal should exist");
        let service_key = db::create_machine_credential(
            &pool,
            db::CreateMachineCredentialParams {
                principal_id: &service_principal.id,
                organization_id: Some(&organization_a.id),
                created_by_principal_id: None,
                expires_at: None,
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
            },
        )
        .await
        .expect("Failed to create service API key");
        let db::MachineCredentialVerification::Authorized(service_context) =
            db::verify_machine_credential(
                &pool,
                &service_key.api_key,
                keylo::models::MACHINE_AUTHORIZATION_SCOPE,
                keylo::models::MACHINE_AUTHORIZATION_AUDIENCE,
            )
            .await
            .expect("Service API key verification should complete")
        else {
            panic!("Active service API key should verify");
        };
        assert_eq!(service_context.principal.principal_type, "service");

        assert!(db::create_machine_credential(
            &pool,
            db::CreateMachineCredentialParams {
                principal_id: &device.principal_id,
                organization_id: Some(&organization_b.id),
                created_by_principal_id: None,
                expires_at: None,
                allowed_scopes: &scopes,
                allowed_audiences: &audiences,
            },
        )
        .await
        .is_err());
        assert!(sqlx::query(
            "UPDATE device_principal_scopes SET organization_id = $1 WHERE principal_id = $2",
        )
        .bind(&organization_b.id)
        .bind(&device.principal_id)
        .execute(&pool)
        .await
        .is_err());

        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &device.principal_id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend device membership");
        assert!(matches!(
            db::verify_machine_credential(
                &pool,
                &created.api_key,
                keylo::models::MACHINE_AUTHORIZATION_SCOPE,
                keylo::models::MACHINE_AUTHORIZATION_AUDIENCE,
            )
            .await
            .expect("Suspended credential verification should complete"),
            db::MachineCredentialVerification::Invalid
        ));
        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &device.principal_id,
            "active",
            None,
            None,
        )
        .await
        .expect("Failed to reactivate device membership");
        assert!(db::revoke_machine_credential_in_scope(
            &pool,
            &device.principal_id,
            Some(&organization_a.id),
            &created.credential.key_id,
            Some("test revocation"),
        )
        .await
        .expect("Failed to revoke device API key"));
        assert!(matches!(
            db::verify_machine_credential(
                &pool,
                &created.api_key,
                keylo::models::MACHINE_AUTHORIZATION_SCOPE,
                keylo::models::MACHINE_AUTHORIZATION_AUDIENCE,
            )
            .await
            .expect("Revoked credential verification should complete"),
            db::MachineCredentialVerification::Invalid
        ));
    }

    #[tokio::test]
    async fn test_organization_role_type_update_and_restore_keep_existing_bindings_compatible() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db().await.expect("PostgreSQL fixture");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("role-types-{suffix}"),
            "Role type regression",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .unwrap();
        let user = db::create_user(
            &pool,
            &format!("role-types-user-{suffix}"),
            &format!("role-types-user-{suffix}@example.test"),
            None,
        )
        .await
        .unwrap();
        let user_principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &user_principal.id,
            "active",
            None,
            None,
        )
        .await
        .unwrap();

        let service_id = format!("role-types-service-{suffix}");
        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &service_id,
                service_secret: "RoleTypeFixture#123",
                name: "Role type service",
                description: None,
                organization_id: Some(&organization.id),
                allowed_scopes: &[],
                allowed_audiences: &[],
                integration_type: "job",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .unwrap();
        let service = db::get_principal_by_ref(&pool, "service", &service_id)
            .await
            .unwrap()
            .unwrap();
        let device = db::create_device(
            &pool,
            db::CreateDeviceParams {
                device_id: &format!("role-types-device-{suffix}"),
                display_name: "Role type device",
                organization_id: Some(&organization.id),
            },
        )
        .await
        .unwrap();

        for (principal_type, principal_id, incompatible_type) in [
            ("user", user_principal.id.as_str(), "service"),
            ("service", service.id.as_str(), "device"),
            ("device", device.principal_id.as_str(), "user"),
        ] {
            // Record a real historical role configuration before widening it.
            let original = db::create_organization_role(
                &pool,
                &format!("role-type-{principal_type}-{suffix}"),
                None,
                incompatible_type,
            )
            .await
            .unwrap();
            let widened = db::update_role(
                &pool,
                &original.id,
                None,
                None,
                Some("all"),
                None,
                Some(original.version),
            )
            .await
            .unwrap()
            .unwrap();
            db::assign_organization_role(&pool, &organization.id, principal_id, &original.id, None)
                .await
                .unwrap();

            if principal_type == "user" {
                // A retained suspended membership must still constrain the role.
                db::upsert_organization_membership(
                    &pool,
                    &organization.id,
                    principal_id,
                    "suspended",
                    None,
                    None,
                )
                .await
                .unwrap();
            }

            let update_error = db::update_role(
                &pool,
                &original.id,
                None,
                Some("must not be saved"),
                Some(incompatible_type),
                None,
                Some(widened.version),
            )
            .await
            .expect_err("Incompatible type update must be rejected");
            assert!(update_error
                .to_string()
                .starts_with("role_assignable_to_conflicts_with_existing_assignments"));
            let restore_error = db::restore_role(&pool, &original.id, &original, widened.version)
                .await
                .expect_err("Incompatible historical type must not be restored");
            assert!(restore_error
                .to_string()
                .starts_with("role_assignable_to_conflicts_with_existing_assignments"));
            let unchanged = db::get_role_by_id(&pool, &original.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(unchanged.assignable_to, "all");
            assert_eq!(unchanged.description, widened.description);
            assert_eq!(unchanged.version, widened.version);
            let bindings =
                db::get_organization_role_bindings(&pool, &organization.id, principal_id)
                    .await
                    .unwrap();
            assert!(bindings
                .iter()
                .any(|binding| binding.role_id == original.id));

            let compatible = db::update_role(
                &pool,
                &original.id,
                None,
                None,
                Some(principal_type),
                None,
                Some(widened.version),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(compatible.assignable_to, principal_type);
        }
    }

    /// Wait for a real PostgreSQL lock dependency rather than relying on sleeps
    /// to guess that a concurrent operation has reached its critical section.
    async fn wait_for_database_lock_wait(pool: &PgPool, blocker_pid: i32) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE datname = current_database()
                          AND $1 = ANY(pg_blocking_pids(pid))
                    )",
                )
                .bind(blocker_pid)
                .fetch_one(pool)
                .await
                .expect("Inspect real PostgreSQL lock dependencies");
                if waiting {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("The competing operation must wait on the locked database row");
    }

    #[tokio::test]
    async fn test_role_type_update_rechecks_bindings_after_concurrent_grant_commits() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db().await.expect("PostgreSQL fixture");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user = db::create_user_with_email_verified_as_class(
            &pool,
            &format!("role-race-{suffix}"),
            &format!("role-race-{suffix}@example.test"),
            None,
            false,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
        )
        .await
        .unwrap();
        let principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();

        // Exercise each platform binding representation independently, including
        // a legacy row that has not yet been copied into principal_roles.
        for principal_binding in [false, true] {
            let role = db::create_role(
                &pool,
                &format!("grant-race-{principal_binding}-{suffix}"),
                None,
            )
            .await
            .unwrap();
            let mut grant = pool.begin().await.unwrap();
            let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *grant)
                .await
                .unwrap();
            sqlx::query("SELECT 1 FROM roles WHERE id = $1 FOR SHARE")
                .bind(&role.id)
                .fetch_one(&mut *grant)
                .await
                .unwrap();
            if principal_binding {
                sqlx::query("INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2)")
                    .bind(&principal.id)
                    .bind(&role.id)
                    .execute(&mut *grant)
                    .await
                    .unwrap();
            } else {
                sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
                    .bind(&user.id)
                    .bind(&role.id)
                    .execute(&mut *grant)
                    .await
                    .unwrap();
            }
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::join!(
                    db::update_role(
                        &pool,
                        &role.id,
                        None,
                        None,
                        Some("service"),
                        None,
                        Some(role.version),
                    ),
                    async {
                        wait_for_database_lock_wait(&pool, blocker_pid).await;
                        grant.commit().await.unwrap();
                    },
                )
            })
            .await
            .expect("Grant and role update must not deadlock");
            let error = result.expect_err("Update must observe the newly committed binding");
            assert!(error
                .to_string()
                .starts_with("role_assignable_to_conflicts_with_existing_assignments"));
            let unchanged = db::get_role_by_id(&pool, &role.id).await.unwrap().unwrap();
            assert_eq!(unchanged.assignable_to, "all");
            assert_eq!(unchanged.version, role.version);
        }
    }

    #[tokio::test]
    async fn test_user_provisioning_rechecks_role_type_after_concurrent_update_commits() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db().await.expect("PostgreSQL fixture");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let role = db::create_role(&pool, &format!("provision-race-{suffix}"), None)
            .await
            .unwrap();
        let username = format!("provision-race-{suffix}");
        let email = format!("{username}@example.test");
        let role_ids = [role.id.clone()];
        let mut update = pool.begin().await.unwrap();
        let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *update)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM roles WHERE id = $1 FOR UPDATE")
            .bind(&role.id)
            .fetch_one(&mut *update)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE roles SET assignable_to = 'service', version = version + 1 WHERE id = $1",
        )
        .bind(&role.id)
        .execute(&mut *update)
        .await
        .unwrap();

        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                db::provision_user_with_roles_as_class(
                    &pool,
                    &username,
                    &email,
                    None,
                    keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
                    &role_ids,
                    &[],
                ),
                async {
                    wait_for_database_lock_wait(&pool, blocker_pid).await;
                    update.commit().await.unwrap();
                },
            )
        })
        .await
        .expect("Role update and provisioning must not deadlock");
        let error = result.expect_err("Provisioning must reject the committed service-only role");
        assert!(error
            .to_string()
            .starts_with("role_not_assignable_to_principal_type"));
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = $1")
            .bind(&username)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            count, 0,
            "Rejected provisioning must roll back account creation"
        );
    }

    #[tokio::test]
    async fn test_platform_roles_require_internal_employee_and_fail_closed_for_legacy_bindings() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let platform_role = db::create_role_with_options(
            &pool,
            "admin",
            Some("Platform administrator"),
            "user",
            false,
        )
        .await
        .expect("Failed to create platform role");
        let permission = db::create_permission(
            &pool,
            &format!("platform.read.{suffix}"),
            Some("Platform permission"),
        )
        .await
        .expect("Failed to create platform permission");
        db::assign_permission_to_role(&pool, &platform_role.id, &permission.id)
            .await
            .expect("Failed to bind platform permission");

        let external = db::create_user(
            &pool,
            &format!("external-platform-{suffix}"),
            &format!("external-platform-{suffix}@example.test"),
            Some("ExternalPlatform#123"),
        )
        .await
        .expect("Failed to create external user");
        let external_principal = db::ensure_user_principal(&pool, &external.id)
            .await
            .expect("Failed to resolve external principal")
            .expect("External principal should exist");

        let user_assignment_error = db::assign_role_to_user(&pool, &external.id, &platform_role.id)
            .await
            .expect_err("External customer must not receive a platform role");
        assert!(user_assignment_error
            .to_string()
            .starts_with("external_customer_cannot_receive_platform_role"));
        let principal_assignment_error =
            db::assign_role_to_principal(&pool, &external_principal.id, &platform_role.id)
                .await
                .expect_err("External principal must not receive a platform role");
        assert!(principal_assignment_error
            .to_string()
            .starts_with("external_customer_cannot_receive_platform_role"));
        let denied_user_role_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_roles WHERE user_id = $1 AND role_id = $2",
        )
        .bind(&external.id)
        .bind(&platform_role.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to count denied user roles");
        let denied_principal_role_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM principal_roles WHERE principal_id = $1 AND role_id = $2",
        )
        .bind(&external_principal.id)
        .bind(&platform_role.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to count denied principal roles");
        assert_eq!(denied_user_role_count, 0);
        assert_eq!(denied_principal_role_count, 0);

        // Simulate a pre-bound legacy customer account: read paths must deny it
        // even though the old rows still exist for administrators to inspect.
        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
            .bind(&external.id)
            .bind(&platform_role.id)
            .execute(&pool)
            .await
            .expect("Failed to seed legacy user role");
        sqlx::query("INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2)")
            .bind(&external_principal.id)
            .bind(&platform_role.id)
            .execute(&pool)
            .await
            .expect("Failed to seed legacy principal role");
        assert!(!db::user_is_platform_admin(&pool, &external.id)
            .await
            .expect("Failed to resolve legacy user admin status"));
        assert!(
            !db::user_has_permission(&pool, &external.id, &permission.name)
                .await
                .expect("Failed to check legacy user permission")
        );
        assert!(
            !db::principal_has_permission(&pool, &external_principal.id, &permission.name,)
                .await
                .expect("Failed to check legacy principal permission")
        );
        let _resource = db::create_resource(
            &pool,
            db::CreateResourceParams {
                app: "legacy-guard",
                resource_type: "menu",
                code: &format!("platform.read.{suffix}"),
                name: "Legacy guard resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: std::slice::from_ref(&permission.id),
            },
        )
        .await
        .expect("Failed to create legacy guard resource");
        let visible_resources = db::authorized_resources_for_principal(
            &pool,
            &external_principal.id,
            "legacy-guard",
            "menu",
        )
        .await
        .expect("Failed to resolve legacy resource tree");
        assert!(visible_resources.is_empty());
        assert!(db::set_user_class(
            &pool,
            &external.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("test-admin"),
        )
        .await
        .expect_err("Dirty platform bindings must block promotion")
        .to_string()
        .starts_with("cannot_promote_user_with_existing_platform_roles"));

        let internal = db::create_user(
            &pool,
            &format!("internal-platform-{suffix}"),
            &format!("internal-platform-{suffix}@example.test"),
            Some("InternalPlatform#123"),
        )
        .await
        .expect("Failed to create internal candidate");
        db::set_user_class(
            &pool,
            &internal.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("test-admin"),
        )
        .await
        .expect("Failed to promote internal candidate");
        db::assign_role_to_user(&pool, &internal.id, &platform_role.id)
            .await
            .expect("Internal employee should receive platform role");
        assert!(db::user_is_platform_admin(&pool, &internal.id)
            .await
            .expect("Failed to resolve internal admin status"));

        let second_internal = db::create_user(
            &pool,
            &format!("second-internal-platform-{suffix}"),
            &format!("second-internal-platform-{suffix}@example.test"),
            Some("SecondInternalPlatform#123"),
        )
        .await
        .expect("Failed to create second internal administrator");
        db::set_user_class(
            &pool,
            &second_internal.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("test-admin"),
        )
        .await
        .expect("Failed to promote second internal administrator");
        db::assign_role_to_user(&pool, &second_internal.id, &platform_role.id)
            .await
            .expect("Second internal employee should receive platform role");
        assert!(db::user_is_platform_admin(&pool, &second_internal.id)
            .await
            .expect("Failed to resolve second internal admin status"));

        assert!(db::set_user_class(
            &pool,
            &internal.id,
            keylo::models::USER_CLASS_EXTERNAL_CUSTOMER,
            Some("test-admin"),
        )
        .await
        .expect_err("Platform role must be revoked before demotion")
        .to_string()
        .starts_with("cannot_demote_user_with_platform_roles"));
        let internal_principal = db::get_principal_by_ref(&pool, "user", &internal.id)
            .await
            .expect("Failed to load internal principal")
            .expect("Internal principal should exist");
        assert!(
            db::revoke_role_from_principal(&pool, &internal_principal.id, &platform_role.id,)
                .await
                .expect("Failed to revoke role through Principal path")
        );
        assert!(!db::user_is_platform_admin(&pool, &internal.id)
            .await
            .expect("Failed to resolve revoked admin status"));
        assert!(
            !db::user_has_permission(&pool, &internal.id, &permission.name)
                .await
                .expect("Failed to resolve revoked user permission")
        );
        assert!(
            !db::principal_has_permission(&pool, &internal_principal.id, &permission.name)
                .await
                .expect("Failed to resolve revoked principal permission")
        );
        db::assign_role_to_principal(&pool, &internal_principal.id, &platform_role.id)
            .await
            .expect("Failed to restore platform role through Principal path");
        assert!(db::user_is_platform_admin(&pool, &internal.id)
            .await
            .expect("Principal grant should restore user admin status"));
        assert!(
            db::revoke_role_from_user(&pool, &internal.id, &platform_role.id)
                .await
                .expect("Failed to revoke role through user path")
        );
        assert!(!db::user_is_platform_admin(&pool, &internal.id)
            .await
            .expect("Failed to resolve second revoked admin status"));
        assert!(
            !db::principal_has_permission(&pool, &internal_principal.id, &permission.name)
                .await
                .expect("Failed to resolve second revoked principal permission")
        );

        // The second administrator is a fixture-only account. Remove it with
        // an explicit Global cleanup transaction after the role-path checks.
        let mut cleanup = pool.begin().await.expect("Failed to start fixture cleanup");
        db::set_global_scope(&mut cleanup)
            .await
            .expect("Failed to set cleanup scope");
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&second_internal.id)
            .execute(&mut *cleanup)
            .await
            .expect("Failed to remove second internal administrator fixture");
        cleanup
            .commit()
            .await
            .expect("Failed to commit fixture cleanup");
    }

    #[tokio::test]
    async fn test_super_admin_bootstrap_is_an_internal_member() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let username = format!("bootstrap-admin-{suffix}");
        let config = keylo::config::Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(format!("{username}@example.test")),
            super_admin_password: Some("BootstrapAdmin#123".to_string()),
            ..keylo::config::Config::default()
        };

        db::seed_super_admin_user(&pool, &config)
            .await
            .expect("Failed to seed super administrator");
        let user = db::get_user_by_username(&pool, &username)
            .await
            .expect("Failed to load bootstrap user")
            .expect("Bootstrap user should exist");
        assert_eq!(user.user_class, keylo::models::USER_CLASS_INTERNAL_EMPLOYEE);
        let principal = db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .expect("Failed to load bootstrap principal")
            .expect("Bootstrap principal should exist");
        let membership = db::get_organization_membership(&pool, "org-internal", &principal.id)
            .await
            .expect("Failed to load internal membership")
            .expect("Bootstrap user should join the internal organization");
        assert_eq!(membership.status, "active");
    }

    #[tokio::test]
    async fn test_deleting_user_removes_linked_principal() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let user = db::create_user(
            &pool,
            "deleted-principal-user",
            "deleted-principal-user@example.test",
            Some("Password123!"),
        )
        .await
        .unwrap();
        assert!(db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .unwrap()
            .is_some());

        assert!(db::delete_user(&pool, &user.id, Some("test-admin"))
            .await
            .unwrap());
        assert!(db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_client_creation_and_validation() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        // 创建客户端
        db::create_client(
            &pool,
            "test-client",
            "test-secret",
            "Test Client",
            Some("Test client"),
        )
        .await
        .expect("Failed to create client");

        // 验证客户端存在（secret 已 bcrypt 哈希，验证其存在且可通过 verify）
        let auth_info = db::get_client_auth_info(&pool, "test-client")
            .await
            .expect("Failed to get client auth info");

        assert!(auth_info.is_some(), "Client should exist");
        let (hashed_secret, _) = auth_info.unwrap();
        assert!(
            bcrypt::verify("test-secret", &hashed_secret).unwrap_or(false),
            "Secret hash should match"
        );

        // 验证不存在的客户端
        let non_existent = db::get_client_auth_info(&pool, "non-existent")
            .await
            .expect("Failed to query non-existent client");

        assert_eq!(non_existent, None);
    }

    #[tokio::test]
    async fn test_oidc_authorization_code_is_one_time_use() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let user = db::create_user(
            &pool,
            "oidc-code-user",
            "oidc-code@example.com",
            Some("CodeUser#123"),
        )
        .await
        .expect("Failed to create OIDC code user");
        let client_request = keylo::models::CreateOidcClientRequest {
            client_id: "oidc-code-client".to_string(),
            client_secret: None,
            name: "OIDC code client".to_string(),
            description: None,
            client_type: "public".to_string(),
            redirect_uris: vec!["https://example.com/callback".to_string()],
            grant_types: None,
            scopes: None,
        };
        db::create_oidc_client(&pool, &client_request)
            .await
            .expect("Failed to create OIDC client");
        let code = "authorization-code-value";
        let authorization = keylo::models::OidcAuthorizationCode {
            client_id: client_request.client_id,
            organization_id: None,
            user_id: user.id.clone(),
            redirect_uri: "https://example.com/callback".to_string(),
            scopes: vec!["openid".to_string()],
            nonce: Some("browser-nonce".to_string()),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string(),
            expires_at: chrono::Utc::now().timestamp() + 60,
        };
        db::create_authorization_code(&pool, code, &authorization)
            .await
            .expect("Failed to store authorization code");

        let consumed = db::consume_authorization_code(&pool, code)
            .await
            .expect("Failed to consume authorization code")
            .expect("Authorization code should be active");
        assert_eq!(consumed.client_id, "oidc-code-client");
        assert_eq!(consumed.user_id, user.id);
        assert_eq!(consumed.nonce.as_deref(), Some("browser-nonce"));
        assert!(db::consume_authorization_code(&pool, code)
            .await
            .expect("Failed to check authorization-code replay")
            .is_none());
    }

    #[tokio::test]
    async fn test_organization_oidc_codes_are_revoked_by_lifecycle_changes() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("oidc-lifecycle-{suffix}"),
            "OIDC lifecycle test organization",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create OIDC lifecycle organization");
        let user = db::create_user(
            &pool,
            &format!("oidc-lifecycle-user-{suffix}"),
            &format!("oidc-lifecycle-user-{suffix}@example.test"),
            Some("OidcLifecycle#123"),
        )
        .await
        .expect("Failed to create OIDC lifecycle user");
        let principal = db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .expect("Failed to load OIDC lifecycle principal")
            .expect("OIDC lifecycle principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            None,
            Some(keylo::models::ORGANIZATION_MANAGEMENT_ROLE_OWNER),
        )
        .await
        .expect("Failed to create OIDC lifecycle membership");
        let client = db::create_oidc_client_as_organization_manager(
            &pool,
            &organization.id,
            &principal.id,
            &keylo::models::CreateOidcClientRequest {
                client_id: format!("oidc-lifecycle-client-{suffix}"),
                client_secret: Some("OidcLifecycleSecret#123".to_string()),
                name: "OIDC lifecycle client".to_string(),
                description: None,
                client_type: "confidential".to_string(),
                redirect_uris: vec!["https://example.test/callback".to_string()],
                grant_types: None,
                scopes: None,
            },
        )
        .await
        .expect("Failed to create organization OIDC client");

        let disabled_code = format!("oidc-lifecycle-disabled-{suffix}");
        db::create_authorization_code(
            &pool,
            &disabled_code,
            &keylo::models::OidcAuthorizationCode {
                client_id: client.client_id.clone(),
                organization_id: Some(organization.id.clone()),
                user_id: user.id.clone(),
                redirect_uri: "https://example.test/callback".to_string(),
                scopes: vec!["openid".to_string()],
                nonce: Some("disabled-nonce".to_string()),
                code_challenge: "a".repeat(43),
                expires_at: chrono::Utc::now().timestamp() + 300,
            },
        )
        .await
        .expect("Failed to create organization authorization code");
        db::set_organization_status(
            &pool,
            &organization.id,
            keylo::models::ORGANIZATION_STATUS_DISABLED,
        )
        .await
        .expect("Failed to disable OIDC lifecycle organization");
        assert!(
            db::get_active_authorization_code(&pool, &disabled_code)
                .await
                .expect("Failed to load disabled organization code")
                .is_none(),
            "organization disable must revoke pending OIDC codes"
        );

        db::set_organization_status(
            &pool,
            &organization.id,
            keylo::models::ORGANIZATION_STATUS_ACTIVE,
        )
        .await
        .expect("Failed to restore OIDC lifecycle organization");
        let suspended_code = format!("oidc-lifecycle-suspended-{suffix}");
        db::create_authorization_code(
            &pool,
            &suspended_code,
            &keylo::models::OidcAuthorizationCode {
                client_id: client.client_id.clone(),
                organization_id: Some(organization.id.clone()),
                user_id: user.id.clone(),
                redirect_uri: "https://example.test/callback".to_string(),
                scopes: vec!["openid".to_string()],
                nonce: Some("suspended-nonce".to_string()),
                code_challenge: "b".repeat(43),
                expires_at: chrono::Utc::now().timestamp() + 300,
            },
        )
        .await
        .expect("Failed to create second organization authorization code");
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend OIDC lifecycle membership");
        assert!(
            db::get_active_authorization_code(&pool, &suspended_code)
                .await
                .expect("Failed to load suspended membership code")
                .is_none(),
            "suspended membership must revoke pending OIDC codes"
        );

        // Control the real PostgreSQL interleaving: an issuance request begins
        // while a membership writer owns the organization lock and has changed
        // the membership, but before that change is committed.
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            None,
            None,
        )
        .await
        .unwrap();
        let mut transition = pool.begin().await.unwrap();
        let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *transition)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(&organization.id)
            .fetch_one(&mut *transition)
            .await
            .unwrap();
        let changed = sqlx::query(
            "UPDATE organization_memberships SET status = 'suspended'
             WHERE organization_id = $1 AND principal_id = $2",
        )
        .bind(&organization.id)
        .bind(&principal.id)
        .execute(&mut *transition)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);

        let racing_code = format!("oidc-lifecycle-racing-{suffix}");
        let grant = keylo::models::OidcAuthorizationCode {
            client_id: client.client_id,
            organization_id: Some(organization.id.clone()),
            user_id: user.id,
            redirect_uri: "https://example.test/callback".to_string(),
            scopes: vec!["openid".to_string()],
            nonce: Some("racing-nonce".to_string()),
            code_challenge: "c".repeat(43),
            expires_at: chrono::Utc::now().timestamp() + 300,
        };
        let (issued, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                db::create_authorization_code(&pool, &racing_code, &grant),
                async {
                    wait_for_database_lock_wait(&pool, blocker_pid).await;
                    transition.commit().await.unwrap();
                },
            )
        })
        .await
        .expect("Issuance and membership transition must not deadlock");
        let error = issued.expect_err("Issuance must recheck the committed membership");
        assert!(error
            .to_string()
            .contains("oidc_client_user_context_inactive"));
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            None,
            None,
        )
        .await
        .unwrap();
        assert!(db::get_active_authorization_code(&pool, &racing_code)
            .await
            .unwrap()
            .is_none());
        let fresh_code = format!("oidc-lifecycle-fresh-{suffix}");
        db::create_authorization_code(&pool, &fresh_code, &grant)
            .await
            .unwrap();
        assert!(db::get_active_authorization_code(&pool, &fresh_code)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn test_upstream_oidc_callback_state_is_one_time_use() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let source_name = format!("upstream-state-idp-{}", uuid::Uuid::new_v4());
        let source = db::identity::create_identity_source(
            &pool,
            db::identity::CreateIdentitySourceParams {
                name: &source_name,
                source_type: "oidc_upstream",
                display_name: "Upstream State Test IdP",
                description: None,
                config: &serde_json::json!({}),
                claim_mapping: &serde_json::json!({}),
                jit_enabled: true,
                auto_link_enabled: true,
                active: true,
                allowed_user_class: "external_customer",
                organization_strategy: "none",
                organization_id: None,
            },
        )
        .await
        .expect("Failed to create upstream OIDC source");
        let transaction = keylo::models::new_oidc_upstream_authorization_state();

        db::create_oidc_upstream_authorization(
            &pool,
            &source.id,
            &transaction,
            "encrypted-test-verifier",
            chrono::Utc::now().timestamp() + 60,
        )
        .await
        .expect("Failed to store upstream OIDC transaction");

        let first = db::consume_oidc_upstream_authorization(&pool, &transaction.state)
            .await
            .expect("Failed to consume upstream OIDC transaction");
        assert!(first.is_some(), "The fresh upstream state must be accepted");
        let replay = db::consume_oidc_upstream_authorization(&pool, &transaction.state)
            .await
            .expect("Failed to check replayed upstream OIDC transaction");
        assert!(
            replay.is_none(),
            "A consumed upstream state must not be reusable"
        );
    }

    #[tokio::test]
    async fn test_identity_source_policy_controls_user_class_and_live_organization_membership() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4();
        let customer = db::create_organization(
            &pool,
            &format!("identity-policy-customer-{suffix}"),
            "Identity Policy Customer",
            "customer",
        )
        .await
        .expect("Failed to create customer organization");
        let internal = db::create_organization(
            &pool,
            &format!("identity-policy-internal-{suffix}"),
            "Identity Policy Internal",
            "internal",
        )
        .await
        .expect("Failed to create internal organization");
        let source_name = format!("identity-policy-source-{suffix}");
        let source = db::identity::create_identity_source(
            &pool,
            db::identity::CreateIdentitySourceParams {
                name: &source_name,
                source_type: "oidc_upstream",
                display_name: "Identity Policy Source",
                description: None,
                config: &serde_json::json!({}),
                claim_mapping: &serde_json::json!({}),
                jit_enabled: true,
                auto_link_enabled: true,
                active: true,
                allowed_user_class: "external_customer",
                organization_strategy: "fixed",
                organization_id: Some(&customer.id),
            },
        )
        .await
        .expect("Failed to create fixed customer identity source");
        assert_eq!(source.allowed_user_class, "external_customer");
        assert_eq!(source.organization_strategy, "fixed");
        assert_eq!(
            source.organization_id.as_deref(),
            Some(customer.id.as_str())
        );

        let wrong_kind_name = format!("identity-policy-wrong-kind-{suffix}");
        let wrong_kind = db::identity::create_identity_source(
            &pool,
            db::identity::CreateIdentitySourceParams {
                name: &wrong_kind_name,
                source_type: "oidc_upstream",
                display_name: "Wrong Kind Source",
                description: None,
                config: &serde_json::json!({}),
                claim_mapping: &serde_json::json!({}),
                jit_enabled: true,
                auto_link_enabled: true,
                active: true,
                allowed_user_class: "external_customer",
                organization_strategy: "fixed",
                organization_id: Some(&internal.id),
            },
        )
        .await
        .expect_err("External customer sources must reject internal organizations");
        assert_eq!(
            wrong_kind.to_string(),
            "identity_source_external_customer_requires_customer_organization"
        );

        let username = format!("identity-policy-user-{suffix}");
        let user = db::create_user_with_email_verified_as_class(
            &pool,
            &username,
            &format!("{username}@example.test"),
            None,
            true,
            &source.allowed_user_class,
        )
        .await
        .expect("Failed to create source-policy user");
        assert_eq!(user.user_class, "external_customer");
        db::identity::ensure_identity_source_membership(&pool, &source, &user.id)
            .await
            .expect("Failed to assign fixed source membership");
        let organization_id =
            db::identity::identity_source_login_organization(&pool, &source, &user.id)
                .await
                .expect("Failed to resolve live source organization");
        assert_eq!(organization_id.as_deref(), Some(customer.id.as_str()));

        let principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        db::upsert_organization_membership(
            &pool,
            &customer.id,
            &principal.id,
            "suspended",
            Some("identity-source-policy-test"),
            None,
        )
        .await
        .expect("Failed to suspend fixed source membership");
        assert!(
            db::identity::identity_source_login_organization(&pool, &source, &user.id)
                .await
                .expect("Failed to revalidate suspended source membership")
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_external_identity_mapping_hashes_subject_at_rest() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let username = format!("external-subject-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("ExternalSubject#123"),
        )
        .await
        .expect("Failed to create external mapping user");
        let subject = "upstream-subject-should-not-be-stored";

        db::create_external_user_mapping(&pool, "oidc_upstream:test", subject, &user.id, None)
            .await
            .expect("Failed to create external mapping");

        let stored_subject: String = sqlx::query_scalar(
            "SELECT external_user_id FROM external_user_mappings WHERE provider = $1",
        )
        .bind("oidc_upstream:test")
        .fetch_one(&pool)
        .await
        .expect("Failed to read stored external mapping key");
        assert_ne!(stored_subject, subject);
        assert_eq!(stored_subject.len(), 64);
        assert_eq!(
            db::get_mapped_user_id(&pool, "oidc_upstream:test", subject)
                .await
                .expect("Failed to resolve hashed external mapping"),
            Some(user.id)
        );
    }

    #[tokio::test]
    async fn test_refresh_token_operations() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        let token_id = "test-jti";
        let client_id = "test-client";
        let token = "test.jwt.token";
        let expires_at = chrono::Utc::now().timestamp() + 3600;

        db::create_client(
            &pool,
            client_id,
            "test-secret",
            "Test Client",
            Some("Test client"),
        )
        .await
        .expect("Failed to create client");

        // 创建refresh token
        db::create_refresh_token(&pool, token_id, client_id, token, expires_at)
            .await
            .expect("Failed to create refresh token");

        // 验证token存在
        let token_data = db::validate_refresh_token(&pool, token)
            .await
            .expect("Failed to validate refresh token");

        assert_eq!(
            token_data,
            Some((token_id.to_string(), client_id.to_string()))
        );

        // 撤销token
        db::revoke_refresh_token(&pool, token_id)
            .await
            .expect("Failed to revoke refresh token");

        // 验证token已被撤销
        let revoked_token = db::validate_refresh_token(&pool, token)
            .await
            .expect("Failed to validate revoked token");

        assert_eq!(revoked_token, None);
    }

    #[tokio::test]
    async fn test_consume_refresh_token_is_one_time_use() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        let token_id = "test-consume-jti";
        let client_id = "test-client";
        let token = "test.consume.jwt.token";
        let expires_at = chrono::Utc::now().timestamp() + 3600;

        db::create_client(
            &pool,
            client_id,
            "test-secret",
            "Test Client",
            Some("Test client"),
        )
        .await
        .expect("Failed to create client");

        db::create_refresh_token(&pool, token_id, client_id, token, expires_at)
            .await
            .expect("Failed to create refresh token");

        let consumed = db::consume_refresh_token(&pool, token)
            .await
            .expect("Failed to consume refresh token");
        assert_eq!(
            consumed,
            Some((token_id.to_string(), client_id.to_string()))
        );

        let replay = db::consume_refresh_token(&pool, token)
            .await
            .expect("Failed to check consumed refresh token");
        assert_eq!(replay, None);
    }

    #[tokio::test]
    async fn test_blacklist_operations() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        let token = "test.blacklisted.token";
        let reason = "Test blacklist";
        let expires_at = chrono::Utc::now().timestamp() + 3600;

        // 将token加入黑名单
        db::blacklist_token(&pool, token, Some(reason), expires_at)
            .await
            .expect("Failed to blacklist token");

        // 验证token在黑名单中
        let is_blacklisted = db::is_token_blacklisted(&pool, token)
            .await
            .expect("Failed to check blacklist");

        assert!(is_blacklisted);

        // 验证不存在的token不在黑名单中
        let not_blacklisted = db::is_token_blacklisted(&pool, "not.blacklisted.token")
            .await
            .expect("Failed to check blacklist");

        assert!(!not_blacklisted);

        // 获取黑名单列表
        let blacklisted_tokens = db::get_active_blacklisted_tokens(&pool)
            .await
            .expect("Failed to get blacklisted tokens");

        assert_eq!(blacklisted_tokens.len(), 1);
        assert!(!blacklisted_tokens[0].0.is_empty());
    }

    #[tokio::test]
    async fn test_cleanup_operations() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        db::create_client(
            &pool,
            "test-client",
            "test-secret",
            "Test Client",
            Some("Test client"),
        )
        .await
        .expect("Failed to create client");

        // 创建一个过期的refresh token
        let expired_time = 1577836800; // 2020-01-01 (过去的时间)
        db::create_refresh_token(
            &pool,
            "expired-jti",
            "test-client",
            "expired.token",
            expired_time,
        )
        .await
        .expect("Failed to create expired refresh token");

        // 创建一个过期的黑名单token
        db::blacklist_token(
            &pool,
            "expired.blacklisted.token",
            Some("Expired"),
            expired_time,
        )
        .await
        .expect("Failed to create expired blacklisted token");

        // 验证它们存在
        let expired_refresh = db::validate_refresh_token(&pool, "expired.token")
            .await
            .expect("Failed to check expired refresh token");
        assert_eq!(expired_refresh, None); // 应该因为过期而返回None

        let expired_blacklisted = db::is_token_blacklisted(&pool, "expired.blacklisted.token")
            .await
            .expect("Failed to check expired blacklisted token");
        assert!(!expired_blacklisted); // 应该因为过期而返回false

        // 运行清理
        let refresh_cleaned = db::cleanup_expired_refresh_tokens(&pool)
            .await
            .expect("Failed to cleanup refresh tokens");

        let blacklist_cleaned = db::cleanup_expired_blacklisted_tokens(&pool)
            .await
            .expect("Failed to cleanup blacklisted tokens");

        // 验证清理函数可执行（u64 类型总是 >= 0）
        let _ = refresh_cleaned;
        let _ = blacklist_cleaned;
    }

    #[tokio::test]
    async fn test_audit_log_operations() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        db::create_audit_log(
            &pool,
            "auth.token.success",
            Some("cli"),
            Some("Access token issued"),
        )
        .await
        .expect("Failed to create audit log");

        let logs = db::get_recent_audit_logs(&pool, 10)
            .await
            .expect("Failed to query audit logs");

        assert!(!logs.is_empty());
        assert_eq!(logs[0].0, "auth.token.success");
        assert_eq!(logs[0].1.as_deref(), Some("cli"));
    }

    #[tokio::test]
    async fn test_authorization_audit_log_filters() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        db::create_authorization_audit_log(
            &pool,
            None,
            "allow",
            Some("inventory:read"),
            None,
            Some("reason=permission_granted"),
        )
        .await
        .expect("Failed to create allowed authorization audit log");
        db::create_authorization_audit_log(
            &pool,
            None,
            "deny",
            Some("inventory:write"),
            None,
            Some("reason=permission_not_bound"),
        )
        .await
        .expect("Failed to create denied authorization audit log");

        let logs = db::list_authorization_audit_logs(&pool, None, Some("deny"), None, None, 10, 0)
            .await
            .expect("Failed to filter authorization audit logs");

        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].decision, "deny");
        assert_eq!(logs[0].permission_name.as_deref(), Some("inventory:write"));
    }

    #[tokio::test]
    async fn test_authorization_audit_log_cleanup() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");

        db::create_authorization_audit_log(&pool, None, "deny", None, None, None)
            .await
            .expect("Failed to create authorization audit log");
        sqlx::query(
            "UPDATE authorization_audit_logs
             SET created_at = NOW() - INTERVAL '2 days'",
        )
        .execute(&pool)
        .await
        .expect("Failed to age authorization audit log");
        db::create_authorization_audit_log(&pool, None, "allow", None, None, None)
            .await
            .expect("Failed to create recent authorization audit log");

        let deleted = db::cleanup_old_authorization_audit_logs(&pool, 1)
            .await
            .expect("Failed to clean authorization audit logs");
        let remaining = db::list_authorization_audit_logs(&pool, None, None, None, None, 10, 0)
            .await
            .expect("Failed to list remaining authorization audit logs");

        assert!(deleted >= 1);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].decision, "allow");
    }

    #[tokio::test]
    async fn test_organization_managers_are_scoped_and_membership_writes_are_idempotent() {
        let _guard = DB_TEST_LOCK.lock().await;
        let pool = setup_test_db()
            .await
            .expect("TEST_DATABASE_URL must point to a working PostgreSQL test database");
        let suffix = uuid::Uuid::new_v4().simple().to_string();

        let owner = db::create_user(
            &pool,
            &format!("org-owner-{suffix}"),
            &format!("org-owner-{suffix}@example.test"),
            Some("OrgOwner#123"),
        )
        .await
        .expect("Failed to create organization owner");
        db::promote_user_to_internal_employee(&pool, &owner.id, Some("test-admin"))
            .await
            .expect("Failed to promote organization owner")
            .expect("Organization owner should exist");
        let owner_principal = db::ensure_user_principal(&pool, &owner.id)
            .await
            .expect("Failed to resolve owner principal")
            .expect("Owner principal should exist");

        let member = db::create_user(
            &pool,
            &format!("org-member-{suffix}"),
            &format!("org-member-{suffix}@example.test"),
            Some("OrgMember#123"),
        )
        .await
        .expect("Failed to create organization member");
        db::set_user_class(
            &pool,
            &member.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("test-admin"),
        )
        .await
        .expect("Failed to promote member class")
        .expect("Member should exist");
        let member_principal = db::ensure_user_principal(&pool, &member.id)
            .await
            .expect("Failed to resolve member principal")
            .expect("Member principal should exist");

        let invited = db::invite_organization_member_as_manager(
            &pool,
            "org-internal",
            &owner_principal.id,
            &member_principal.id,
            None,
        )
        .await
        .expect("Owner should invite a member");
        assert_eq!(invited.status, "pending");
        assert_eq!(invited.management_role, "member");
        let repeated_invite = db::invite_organization_member_as_manager(
            &pool,
            "org-internal",
            &owner_principal.id,
            &member_principal.id,
            None,
        )
        .await
        .expect("Repeated invite should be idempotent");
        assert_eq!(repeated_invite.status, "pending");
        assert_eq!(repeated_invite.joined_at, invited.joined_at);

        let joined = db::join_organization_membership(&pool, "org-internal", &member_principal.id)
            .await
            .expect("Member should accept the invitation");
        assert_eq!(joined.status, "active");
        let repeated_join =
            db::join_organization_membership(&pool, "org-internal", &member_principal.id)
                .await
                .expect("Repeated join should be idempotent");
        assert_eq!(repeated_join.joined_at, joined.joined_at);

        db::update_organization_membership_as_manager(
            &pool,
            "org-internal",
            &owner_principal.id,
            &member_principal.id,
            "active",
            Some("admin"),
        )
        .await
        .expect("Owner should promote a member to organization admin");
        assert!(db::update_organization_membership_as_manager(
            &pool,
            "org-internal",
            &member_principal.id,
            &owner_principal.id,
            "suspended",
            None,
        )
        .await
        .is_err());

        let role = db::create_organization_role(
            &pool,
            &format!("org-manager-role-{suffix}"),
            Some("Organization role binding"),
            "user",
        )
        .await
        .expect("Failed to create organization role");
        let binding = db::assign_organization_role_as_manager(
            &pool,
            "org-internal",
            &owner_principal.id,
            &member_principal.id,
            &role.id,
        )
        .await
        .expect("Owner should assign organization role");
        assert_eq!(binding.scope, "organization");
        assert!(db::revoke_organization_role_as_manager(
            &pool,
            "org-internal",
            &owner_principal.id,
            &member_principal.id,
            &role.id,
        )
        .await
        .expect("Owner should revoke organization role"));
        assert!(!db::revoke_organization_role_as_manager(
            &pool,
            "org-internal",
            &owner_principal.id,
            &member_principal.id,
            &role.id,
        )
        .await
        .expect("Repeated role revoke should be idempotent"));

        assert!(db::invite_organization_member_as_manager(
            &pool,
            "org-does-not-exist",
            &owner_principal.id,
            &member_principal.id,
            None,
        )
        .await
        .is_err());
    }
}
