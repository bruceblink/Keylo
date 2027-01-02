//! Exercise the actual maintenance binary against exclusively synthetic data.
//! Database-dependent cases require a newly allocated acceptance database.

#[cfg(unix)]
mod unix {
    use aes_gcm::{
        aead::{
            rand_core::{OsRng, RngCore},
            Aead, KeyInit,
        },
        Aes256Gcm, Nonce,
    };
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use keylo::{
        db::{
            self,
            oauth_provider_migration::{
                migrate_oauth_provider_credentials, ProviderMigrationError, ProviderMigrationMode,
                ProviderMigrationSnapshot,
            },
        },
        provider_credentials::{ProviderCredentialDomain::LegacyOAuth, ProviderKeyring},
    };
    use serde_json::{json, Value};
    use sqlx::{postgres::PgPoolOptions, PgPool};
    use std::{
        fs,
        ops::Deref,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
        process::{Command, Output},
        time::Duration,
    };

    /// 为 ignored 验收测试拥有一个随机命名的 PostgreSQL 数据库。
    /// 输入指向临时测试服务；该守卫只创建和删除本进程拥有的数据库。
    struct DisposableDatabase {
        pool: PgPool,
        admin: PgPool,
        raw: String,
        name: String,
        cleaned: bool,
    }

    impl Deref for DisposableDatabase {
        type Target = PgPool;

        fn deref(&self) -> &Self::Target {
            &self.pool
        }
    }

    impl DisposableDatabase {
        async fn new() -> Self {
            let raw = std::env::var("TEST_DATABASE_URL")
                .expect("TEST_DATABASE_URL must identify a disposable PostgreSQL server");
            let mut url = url::Url::parse(&raw).expect("TEST_DATABASE_URL must be a valid URL");
            assert!(matches!(url.host_str(), Some("127.0.0.1" | "[::1]")));
            assert!(
                url.port().is_some(),
                "TEST_DATABASE_URL requires an explicit port"
            );
            assert!(
                !url.username().is_empty(),
                "TEST_DATABASE_URL requires a username"
            );
            assert!(
                url.password().is_some_and(|password| !password.is_empty()),
                "TEST_DATABASE_URL requires a non-empty password"
            );
            assert!(url.query().is_none() && url.fragment().is_none());
            let name = format!("keylo_oauth_acceptance_{}", uuid::Uuid::new_v4().simple());
            let mut admin_url = url.clone();
            admin_url.set_path("/postgres");
            let admin = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(5))
                .connect(admin_url.as_str())
                .await
                .expect("connect to disposable PostgreSQL server");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE \"{name}\" TEMPLATE template0"
            )))
            .execute(&admin)
            .await
            .expect("create disposable PostgreSQL database");
            url.set_path(&format!("/{name}"));
            let database_url = url.to_string();
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(5))
                .connect(&database_url)
                .await
                .expect("connect to newly created PostgreSQL database");
            Self {
                pool,
                admin,
                raw: database_url,
                name,
                cleaned: false,
            }
        }

        async fn cleanup(mut self) {
            self.cleaned = true;
            self.pool.close().await;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE \"{}\" WITH (FORCE)",
                self.name
            )))
            .execute(&self.admin)
            .await
            .expect("remove disposable PostgreSQL database");
            self.admin.close().await;
        }
    }

    impl Drop for DisposableDatabase {
        fn drop(&mut self) {
            if self.cleaned {
                return;
            }
            let name = self.name.clone();
            let admin = self.admin.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "DROP DATABASE \"{name}\" WITH (FORCE)"
                    )))
                    .execute(&admin)
                    .await;
                    admin.close().await;
                });
            }
        }
    }

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "keylo-provider-migration-{}",
                uuid::Uuid::new_v4().simple()
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self { root }
        }

        fn file(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.root.join(name);
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(data).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            file.sync_all().unwrap();
            path
        }

        fn command(&self) -> Command {
            let mut command = Command::new(env!("CARGO_BIN_EXE_keylo"));
            command
                .arg("oauth-provider-credentials")
                .env_clear()
                .current_dir(&self.root)
                .env("HOME", &self.root);
            if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
                command.env("LD_LIBRARY_PATH", path);
            }
            command
        }

        fn configured(&self, raw_url: &str, byte: u8) -> (Command, ProviderKeyring) {
            self.with_ring(raw_url, "fixture-key", &[("fixture-key", byte)])
        }

        fn with_ring(
            &self,
            raw_url: &str,
            active: &str,
            keys: &[(&str, u8)],
        ) -> (Command, ProviderKeyring) {
            let mut url = url::Url::parse(raw_url).unwrap();
            let password = urlencoding::decode(url.password().unwrap())
                .unwrap()
                .into_owned();
            url.set_password(None).unwrap();
            url.set_query(Some("sslmode=disable"));
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            let entries: Vec<Value> = keys
                .iter()
                .map(|(id, byte)| {
                    json!({
                        "key_id":id,"key":URL_SAFE_NO_PAD.encode([*byte;32])
                    })
                })
                .collect();
            let raw = serde_json::to_vec(&json!({
                "version":1,"active_key_id":active,"keys":entries
            }))
            .unwrap();
            let ring = ProviderKeyring::parse(&raw).unwrap();
            let ring_file = self.file(&format!("ring-{suffix}"), &raw);
            let mut db_key = [0u8; 32];
            OsRng.fill_bytes(&mut db_key);
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);
            let cipher = Aes256Gcm::new_from_slice(&db_key).unwrap();
            let encrypted = cipher
                .encrypt(Nonce::from_slice(&nonce), password.as_bytes())
                .unwrap();
            let envelope = format!(
                "secret:v1:aes-256-gcm:{}:{}",
                STANDARD.encode(nonce),
                STANDARD.encode(encrypted)
            );
            let encrypted_file = self.file(&format!("password-{suffix}.enc"), envelope.as_bytes());
            let key_file = self.file(
                &format!("password-{suffix}.key"),
                STANDARD.encode(db_key).as_bytes(),
            );
            let mut command = self.command();
            command
                .env("DATABASE_URL", url.as_str())
                .env("PROVIDER_CREDENTIAL_KEYRING_FILE", ring_file)
                .env("DATABASE_PASSWORD_ENC_FILE", encrypted_file)
                .env("DATABASE_PASSWORD_KEY_FILE", key_file);
            (command, ring)
        }

        fn no_service_side_effects(&self) {
            for name in ["keys", "logs", ".secrets"] {
                assert!(!self.root.join(name).exists());
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn rejected(output: Output, message: &str) {
        assert!(!output.status.success(), "expected maintenance rejection");
        assert!(
            output.stdout.is_empty(),
            "rejected operation must not report success"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "expected fixed diagnostic");
        assert!(!stderr.contains("synthetic-sensitive"));
        assert!(!stderr.contains("postgres://"));
    }

    #[test]
    fn maintenance_failure_reports_status_without_child_output() {
        use std::os::unix::process::ExitStatusExt;
        let output = Output {
            status: std::process::ExitStatus::from_raw(7 << 8),
            stdout: b"synthetic-sensitive-output".to_vec(),
            stderr: b"synthetic-sensitive-diagnostic".to_vec(),
        };
        let failure = std::panic::catch_unwind(|| report(output)).unwrap_err();
        let message = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(message.contains("exit status: 7"));
        assert!(!message.contains("synthetic-sensitive"));
    }

    // Identify the failing maintenance step without logging either child stream.
    #[track_caller]
    fn report(output: Output) -> Value {
        assert!(
            output.status.success(),
            "maintenance command failed: {}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "unexpected maintenance diagnostics"
        );
        let data: Value = serde_json::from_slice(&output.stdout).expect("only aggregate JSON");
        assert_eq!(data.as_object().unwrap().len(), 4);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-sensitive"));
        data
    }

    fn snapshot(legacy: u64, encrypted: u64, required: bool) -> ProviderMigrationSnapshot {
        ProviderMigrationSnapshot {
            legacy,
            encrypted,
            encryption_required: required,
        }
    }

    fn snapshot_json(value: ProviderMigrationSnapshot) -> Value {
        serde_json::to_value(value).unwrap()
    }

    fn apply_args(database: &str, expected: ProviderMigrationSnapshot) -> Vec<String> {
        [
            "apply".to_owned(),
            "--database".into(),
            database.into(),
            "--expect-legacy".into(),
            expected.legacy.to_string(),
            "--expect-encrypted".into(),
            expected.encrypted.to_string(),
            "--expect-policy".into(),
            if expected.encryption_required {
                "enabled".into()
            } else {
                "disabled".into()
            },
            "--confirm-offline-and-backup".into(),
        ]
        .to_vec()
    }

    #[test]
    fn rejects_unconfirmed_arguments_without_loading_service_configuration() {
        let fixture = Fixture::new();
        // A deliberately malformed dotenv file must not be loaded by this command.
        fixture.file(".env", b"=synthetic-sensitive-dotenv\n");
        rejected(
            fixture
                .command()
                .args(["apply", "--database", "fixture"])
                .output()
                .unwrap(),
            "Usage:",
        );
        rejected(
            fixture
                .command()
                .args(["check", "--database", "fixture"])
                .output()
                .unwrap(),
            "Explicit maintenance DATABASE_URL",
        );
        rejected(
            fixture
                .command()
                .env("PGHOSTADDR", "192.0.2.10")
                .args(["check", "--database", "fixture"])
                .output()
                .unwrap(),
            "Remove ambient PostgreSQL",
        );
        fixture.no_service_side_effects();
    }

    async fn empty_database() -> DisposableDatabase {
        let fixture = DisposableDatabase::new().await;
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'",
        )
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(tables, 0, "test requires an empty disposable database");
        fixture
    }

    async fn isolated_pool() -> DisposableDatabase {
        let fixture = empty_database().await;
        db::run_migrations(&fixture.pool).await.unwrap();
        fixture
    }

    async fn fingerprint(pool: &PgPool) -> String {
        // Synthetic-only fingerprints; never print stored credential values.
        sqlx::query_scalar(
            "SELECT md5(jsonb_build_object(
                'providers',(SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY id),'[]') FROM oauth_providers p),
                'policy',(SELECT jsonb_agg(to_jsonb(p)) FROM oauth_provider_credential_policy p),
                'accounts',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY id),'[]') FROM user_oauth_accounts a),
                'users',(SELECT coalesce(jsonb_agg(to_jsonb(u) ORDER BY id),'[]') FROM users u)
            )::text)",
        ).fetch_one(pool).await.unwrap()
    }

    async fn metadata_fingerprint(pool: &PgPool) -> String {
        sqlx::query_scalar(
            "SELECT md5(jsonb_build_object(
              'providers',(SELECT coalesce(jsonb_agg(to_jsonb(p)-'client_secret_format'-'client_secret_value'-'updated_at' ORDER BY id),'[]') FROM oauth_providers p),
              'accounts',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY id),'[]') FROM user_oauth_accounts a),
              'users',(SELECT coalesce(jsonb_agg(to_jsonb(u) ORDER BY id),'[]') FROM users u)
            )::text)",
        ).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL server"]
    async fn native_migration_is_atomic_verified_and_idempotent() {
        let pool = isolated_pool().await;
        let raw = pool.raw.as_str();
        let name = pool.name.as_str();
        let fixture = Fixture::new();
        let historical = [
            ("a-legacy", "synthetic-sensitive-first", true),
            (
                "b-legacy",
                "provider-secret:v1:synthetic-sensitive-literal",
                false,
            ),
            ("c-legacy", "", true),
        ];
        for (id, secret, active) in historical {
            sqlx::query(
                "INSERT INTO oauth_providers
                 (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url,active,updated_at)
                 VALUES ($1,$1,'fixture',$2,'plaintext-v0','https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback',$3,'2026-01-01')",
            ).bind(id).bind(secret).bind(active).execute(&pool.pool).await.unwrap();
        }
        sqlx::query("INSERT INTO users(id,username,email,password_hash) VALUES('fixture-user','fixture-user','fixture@example.test','synthetic-hash')").execute(&pool.pool).await.unwrap();
        sqlx::query("INSERT INTO user_oauth_accounts(id,user_id,provider_id,provider_user_id) VALUES('fixture-account','fixture-user','b-legacy','fixture-subject')").execute(&pool.pool).await.unwrap();

        let before = snapshot(3, 0, false);
        let original = fingerprint(&pool.pool).await;
        let (mut command, ring) = fixture.configured(raw, 7);
        let checked = report(
            command
                .args(["check", "--database", name])
                .output()
                .unwrap(),
        );
        assert_eq!(
            checked,
            json!({"before":snapshot_json(before),"after":snapshot_json(before),"migrated":0,"applied":false})
        );
        assert_eq!(fingerprint(&pool.pool).await, original);
        assert_eq!(
            migrate_oauth_provider_credentials(
                &pool.pool,
                &ring,
                "wrong-database",
                ProviderMigrationMode::Check
            )
            .await,
            Err(ProviderMigrationError::TargetMismatch)
        );

        // An incomplete/failed migration ledger must not be repaired or ignored.
        sqlx::query("UPDATE _sqlx_migrations SET success=FALSE WHERE version=20261213160000")
            .execute(&pool.pool)
            .await
            .unwrap();
        let (mut command, _) = fixture.configured(raw, 7);
        rejected(
            command
                .args(["check", "--database", name])
                .output()
                .unwrap(),
            "exact successful SQLx ledger",
        );
        sqlx::query("UPDATE _sqlx_migrations SET success=TRUE WHERE version=20261213160000")
            .execute(&pool.pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool.pool).await, original);

        let (mut command, _) = fixture.configured(raw, 7);
        rejected(
            command
                .args(apply_args(name, snapshot(2, 1, false)))
                .output()
                .unwrap(),
            "aggregate expectation changed",
        );
        assert_eq!(fingerprint(&pool.pool).await, original);

        // A concurrent provider writer holds ROW EXCLUSIVE; maintenance
        // must fail promptly instead of taking a partial snapshot.
        let mut writer = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE public.oauth_providers IN ROW EXCLUSIVE MODE")
            .execute(&mut *writer)
            .await
            .unwrap();
        let (mut command, _) = fixture.configured(raw, 7);
        rejected(
            command.args(apply_args(name, before)).output().unwrap(),
            "locks unavailable",
        );
        writer.rollback().await.unwrap();
        assert_eq!(fingerprint(&pool.pool).await, original);

        // Inject failure on the second sorted row. The probe sequence is
        // intentionally nontransactional and proves the first UPDATE ran.
        sqlx::raw_sql(
            "CREATE SEQUENCE public.fixture_migration_probe;
             CREATE FUNCTION public.fixture_fail_second() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF OLD.id = 'a-legacy' AND NEW.client_secret_format = 'aes-256-gcm-v1' THEN
                 PERFORM nextval('public.fixture_migration_probe');
               ELSIF OLD.id = 'b-legacy' AND NEW.client_secret_format = 'aes-256-gcm-v1' THEN
                 RAISE EXCEPTION 'synthetic-sensitive-injected-failure';
               END IF;
               RETURN NEW;
             END; $$;
             CREATE TRIGGER zz_fixture_fail_second BEFORE UPDATE ON public.oauth_providers
             FOR EACH ROW EXECUTE FUNCTION public.fixture_fail_second();",
        )
        .execute(&pool.pool)
        .await
        .unwrap();
        let (mut command, _) = fixture.configured(raw, 7);
        rejected(
            command.args(apply_args(name, before)).output().unwrap(),
            "rejected or rolled back",
        );
        let observed: bool =
            sqlx::query_scalar("SELECT is_called FROM public.fixture_migration_probe")
                .fetch_one(&pool.pool)
                .await
                .unwrap();
        assert!(
            observed,
            "first write must have actually reached the trigger"
        );
        assert_eq!(fingerprint(&pool.pool).await, original);
        sqlx::raw_sql("DROP TRIGGER zz_fixture_fail_second ON public.oauth_providers; DROP FUNCTION public.fixture_fail_second(); DROP SEQUENCE public.fixture_migration_probe;")
            .execute(&pool.pool).await.unwrap();

        // An oversized historical value fails preflight without fetching or
        // partially changing other records.
        sqlx::query(
            "UPDATE oauth_providers SET client_secret_value=repeat('x',4097) WHERE id='a-legacy'",
        )
        .execute(&pool.pool)
        .await
        .unwrap();
        let oversized = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.configured(raw, 7);
        rejected(
            command.args(apply_args(name, before)).output().unwrap(),
            "rejected or rolled back",
        );
        assert_eq!(fingerprint(&pool.pool).await, oversized);
        sqlx::query("UPDATE oauth_providers SET client_secret_value=$1 WHERE id='a-legacy'")
            .bind(historical[0].1)
            .execute(&pool.pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool.pool).await, original);

        let encrypted = db::create_oauth_provider(
            &pool.pool,
            "already-encrypted",
            "fixture",
            "synthetic-sensitive-existing",
            "https://idp.example.test/auth",
            "https://idp.example.test/token",
            "https://idp.example.test/user",
            "profile",
            "https://keylo.example.test/callback",
            Some(&ring),
        )
        .await
        .unwrap();
        let existing: (String, chrono::NaiveDateTime) = sqlx::query_as(
            "SELECT client_secret_value,updated_at FROM oauth_providers WHERE id=$1",
        )
        .bind(&encrypted.id)
        .fetch_one(&pool.pool)
        .await
        .unwrap();
        let mixed = snapshot(3, 1, true);
        let mixed_before = fingerprint(&pool.pool).await;
        let (mut wrong, _) = fixture.configured(raw, 8);
        rejected(
            wrong.args(apply_args(name, mixed)).output().unwrap(),
            "credential authentication failed",
        );
        assert_eq!(fingerprint(&pool.pool).await, mixed_before);
        sqlx::query("UPDATE oauth_providers SET client_secret_value='synthetic-sensitive-corrupt' WHERE id=$1").bind(&encrypted.id).execute(&pool.pool).await.unwrap();
        let corrupt = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.configured(raw, 7);
        rejected(
            command.args(apply_args(name, mixed)).output().unwrap(),
            "credential authentication failed",
        );
        assert_eq!(fingerprint(&pool.pool).await, corrupt);
        sqlx::query("UPDATE oauth_providers SET client_secret_value=$1 WHERE id=$2")
            .bind(&existing.0)
            .bind(&encrypted.id)
            .execute(&pool.pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool.pool).await, mixed_before);

        let metadata = metadata_fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.configured(raw, 7);
        let done = report(command.args(apply_args(name, mixed)).output().unwrap());
        let after = snapshot(0, 4, true);
        assert_eq!(
            done,
            json!({"before":snapshot_json(mixed),"after":snapshot_json(after),"migrated":3,"applied":true})
        );
        assert_eq!(metadata_fingerprint(&pool.pool).await, metadata);
        for (id, secret, active) in historical {
            let row:(String,String,bool,bool)=sqlx::query_as("SELECT client_secret_format,client_secret_value,active,updated_at>'2026-01-01' FROM oauth_providers WHERE id=$1").bind(id).fetch_one(&pool.pool).await.unwrap();
            assert_eq!(row.0, "aes-256-gcm-v1");
            assert!(ring.decrypt(LegacyOAuth, id, &row.1).unwrap().expose() == secret);
            assert_eq!(row.2, active);
            assert!(row.3, "converted provider revision must advance");
        }
        let retained: (String, chrono::NaiveDateTime) = sqlx::query_as(
            "SELECT client_secret_value,updated_at FROM oauth_providers WHERE id=$1",
        )
        .bind(&encrypted.id)
        .fetch_one(&pool.pool)
        .await
        .unwrap();
        assert!(
            retained == existing,
            "already encrypted row must not change"
        );
        let final_fingerprint = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.configured(raw, 7);
        let repeated = report(command.args(apply_args(name, after)).output().unwrap());
        assert_eq!(
            repeated,
            json!({"before":snapshot_json(after),"after":snapshot_json(after),"migrated":0,"applied":true})
        );
        assert_eq!(fingerprint(&pool.pool).await, final_fingerprint);
        let (mut command, _) = fixture.configured(raw, 7);
        let checked = report(
            command
                .args(["check", "--database", name])
                .output()
                .unwrap(),
        );
        assert_eq!(checked["after"], snapshot_json(after));
        fixture.no_service_side_effects();
        pool.cleanup().await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL server"]
    async fn native_empty_migration_explicitly_seals_policy() {
        let pool = isolated_pool().await;
        let raw = pool.raw.as_str();
        let name = pool.name.as_str();
        let fixture = Fixture::new();
        let before = snapshot(0, 0, false);
        let after = snapshot(0, 0, true);
        let (mut command, _) = fixture.configured(raw, 7);
        let checked = report(
            command
                .args(["check", "--database", name])
                .output()
                .unwrap(),
        );
        assert_eq!(checked["before"], snapshot_json(before));
        let (mut command, _) = fixture.configured(raw, 7);
        let done = report(command.args(apply_args(name, before)).output().unwrap());
        assert_eq!(
            done,
            json!({"before":snapshot_json(before),"after":snapshot_json(after),"migrated":0,"applied":true})
        );
        let current = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.configured(raw, 7);
        let repeated = report(command.args(apply_args(name, after)).output().unwrap());
        assert_eq!(repeated["after"], snapshot_json(after));
        assert_eq!(fingerprint(&pool.pool).await, current);
        fixture.no_service_side_effects();
        pool.cleanup().await;
    }

    fn rotation_args(database: &str, key: &str, active: u64, retained: u64) -> Vec<String> {
        vec![
            "rotate-apply".into(),
            "--database".into(),
            database.into(),
            "--expect-active-key".into(),
            key.into(),
            "--expect-active".into(),
            active.to_string(),
            "--expect-retained".into(),
            retained.to_string(),
            "--confirm-offline-and-backup".into(),
        ]
    }

    fn rotation_snapshot(key: &str, active: u64, retained: u64) -> Value {
        json!({"active_key_id":key,"active":active,"retained":retained})
    }

    async fn stored_envelopes(pool: &PgPool) -> Vec<(String, String, chrono::NaiveDateTime)> {
        sqlx::query_as("SELECT id,client_secret_value,updated_at FROM oauth_providers ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    async fn seed_encrypted(
        pool: &PgPool,
        ring: &ProviderKeyring,
        id: &str,
        secret: &str,
        active: bool,
    ) {
        let envelope = ring.encrypt(LegacyOAuth, id, secret).unwrap();
        sqlx::query(
            "INSERT INTO oauth_providers
             (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url,active,updated_at)
             VALUES ($1,$1,'fixture',$2,'aes-256-gcm-v1','https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback',$3,'2026-01-01')"
        ).bind(id).bind(envelope).bind(active).execute(pool).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL server"]
    async fn native_rotation_is_atomic_authenticated_and_idempotent() {
        let pool = isolated_pool().await;
        let raw = pool.raw.as_str();
        let name = pool.name.as_str();
        let fixture = Fixture::new();
        let old_keys = [("old-key", 7)];
        let new_keys = [("new-key", 8)];
        let both = [("old-key", 7), ("new-key", 8)];
        let (_, old_ring) = fixture.with_ring(raw, "old-key", &old_keys);
        let (_, new_ring) = fixture.with_ring(raw, "new-key", &new_keys);

        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        rejected(
            command
                .args(["rotate-check", "--database", name])
                .output()
                .unwrap(),
            "fully migrated encrypted store",
        );
        sqlx::query(
            "INSERT INTO oauth_providers (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url)
             VALUES ('legacy','legacy','fixture','synthetic-sensitive-legacy','plaintext-v0','https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback')"
        ).execute(&pool.pool).await.unwrap();
        let legacy_before = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        rejected(
            command
                .args(rotation_args(name, "new-key", 0, 0))
                .output()
                .unwrap(),
            "fully migrated encrypted store",
        );
        assert_eq!(fingerprint(&pool.pool).await, legacy_before);
        assert!(db::delete_oauth_provider(&pool.pool, "legacy")
            .await
            .unwrap());

        let secrets = [
            ("a-old", "synthetic-sensitive-old", true),
            ("b-old", "", false),
            ("c-new", "synthetic-sensitive-new", true),
        ];
        for (id, secret, active) in secrets {
            let ring = if id == "c-new" { &new_ring } else { &old_ring };
            seed_encrypted(&pool.pool, ring, id, secret, active).await;
        }
        sqlx::query("INSERT INTO users(id,username,email,password_hash) VALUES('rotation-user','rotation-user','rotation@example.test','synthetic-hash')").execute(&pool.pool).await.unwrap();
        sqlx::query("INSERT INTO user_oauth_accounts(id,user_id,provider_id,provider_user_id) VALUES('rotation-account','rotation-user','b-old','fixture-subject')").execute(&pool.pool).await.unwrap();
        let before = fingerprint(&pool.pool).await;
        let original = stored_envelopes(&pool.pool).await;
        let metadata = metadata_fingerprint(&pool.pool).await;
        let state = rotation_snapshot("new-key", 1, 2);
        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        assert_eq!(
            report(
                command
                    .args(["rotate-check", "--database", name])
                    .output()
                    .unwrap()
            ),
            json!({"before":state,"after":state,"rotated":0,"applied":false})
        );
        assert_eq!(fingerprint(&pool.pool).await, before);

        for (key, active, retained) in [("old-key", 1, 2), ("new-key", 2, 1)] {
            let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
            rejected(
                command
                    .args(rotation_args(name, key, active, retained))
                    .output()
                    .unwrap(),
                "aggregate expectation changed",
            );
        }
        let (mut missing, _) = fixture.with_ring(raw, "new-key", &new_keys);
        rejected(
            missing
                .args(rotation_args(name, "new-key", 1, 2))
                .output()
                .unwrap(),
            "credential authentication failed",
        );
        let (mut wrong, _) = fixture.with_ring(raw, "new-key", &[("old-key", 9), ("new-key", 8)]);
        rejected(
            wrong
                .args(rotation_args(name, "new-key", 1, 2))
                .output()
                .unwrap(),
            "credential authentication failed",
        );
        assert_eq!(fingerprint(&pool.pool).await, before);

        sqlx::query("UPDATE oauth_providers SET client_secret_value=$1 WHERE id='b-old'")
            .bind(&original[0].1)
            .execute(&pool.pool)
            .await
            .unwrap();
        let tampered = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        rejected(
            command
                .args(rotation_args(name, "new-key", 1, 2))
                .output()
                .unwrap(),
            "credential authentication failed",
        );
        assert_eq!(fingerprint(&pool.pool).await, tampered);
        sqlx::query("UPDATE oauth_providers SET client_secret_value=$1 WHERE id='b-old'")
            .bind(&original[1].1)
            .execute(&pool.pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool.pool).await, before);

        let mut writer = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE public.oauth_providers IN ROW EXCLUSIVE MODE")
            .execute(&mut *writer)
            .await
            .unwrap();
        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        rejected(
            command
                .args(rotation_args(name, "new-key", 1, 2))
                .output()
                .unwrap(),
            "locks unavailable",
        );
        writer.rollback().await.unwrap();

        sqlx::raw_sql(
            "CREATE SEQUENCE public.fixture_rotation_probe;
             CREATE FUNCTION public.fixture_rotation_fail() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                IF OLD.id='a-old' THEN PERFORM nextval('public.fixture_rotation_probe');
                ELSIF OLD.id='b-old' THEN RAISE EXCEPTION 'synthetic-sensitive-injected-failure'; END IF;
                RETURN NEW;
             END; $$;
             CREATE TRIGGER zz_fixture_rotation_fail BEFORE UPDATE ON oauth_providers
             FOR EACH ROW EXECUTE FUNCTION public.fixture_rotation_fail();"
        ).execute(&pool.pool).await.unwrap();
        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        rejected(
            command
                .args(rotation_args(name, "new-key", 1, 2))
                .output()
                .unwrap(),
            "rejected or rolled back",
        );
        let observed: bool =
            sqlx::query_scalar("SELECT is_called FROM public.fixture_rotation_probe")
                .fetch_one(&pool.pool)
                .await
                .unwrap();
        assert!(observed, "first rotation update must have occurred");
        assert_eq!(fingerprint(&pool.pool).await, before);
        sqlx::raw_sql("DROP TRIGGER zz_fixture_rotation_fail ON oauth_providers; DROP FUNCTION public.fixture_rotation_fail(); DROP SEQUENCE public.fixture_rotation_probe;").execute(&pool.pool).await.unwrap();

        let (mut command, _) = fixture.with_ring(raw, "new-key", &both);
        let after = rotation_snapshot("new-key", 3, 0);
        assert_eq!(
            report(
                command
                    .args(rotation_args(name, "new-key", 1, 2))
                    .output()
                    .unwrap()
            ),
            json!({"before":state,"after":after,"rotated":2,"applied":true})
        );
        let actual = stored_envelopes(&pool.pool).await;
        assert_eq!(metadata_fingerprint(&pool.pool).await, metadata);
        for (index, (id, secret, _)) in secrets.into_iter().enumerate() {
            assert_eq!(actual[index].0, id);
            assert!(
                new_ring
                    .decrypt(LegacyOAuth, id, &actual[index].1)
                    .unwrap()
                    .expose()
                    == secret
            );
            if id == "c-new" {
                assert!(actual[index] == original[index]);
            } else {
                assert!(
                    actual[index].1 != original[index].1 && actual[index].2 > original[index].2
                );
                assert!(old_ring.decrypt(LegacyOAuth, id, &actual[index].1).is_err());
            }
        }
        let current = fingerprint(&pool.pool).await;
        let (mut command, _) = fixture.with_ring(raw, "new-key", &new_keys);
        assert_eq!(
            report(
                command
                    .args(rotation_args(name, "new-key", 3, 0))
                    .output()
                    .unwrap()
            ),
            json!({"before":after,"after":after,"rotated":0,"applied":true})
        );
        assert_eq!(fingerprint(&pool.pool).await, current);
        fixture.no_service_side_effects();
        pool.cleanup().await;
    }

    fn owned_database_name(url: &url::Url) -> &str {
        let name = url.path().strip_prefix('/').expect("fixture database path");
        let suffix = name
            .strip_prefix("keylo_oauth_acceptance_")
            .expect("owned fixture database name required");
        assert_eq!(suffix.len(), 32);
        assert!(suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        name
    }

    async fn empty_restore_pool(source: &str, target: &DisposableDatabase) {
        let source = url::Url::parse(source).unwrap();
        let url = url::Url::parse(&target.raw).unwrap();
        assert!(matches!(url.host_str(), Some("127.0.0.1" | "[::1]")));
        assert!(
            url.scheme() == source.scheme()
                && url.host_str() == source.host_str()
                && url.port() == source.port()
                && url.username() == source.username()
                && url.password() == source.password()
        );
        assert!(url.query().is_none() && url.fragment().is_none());
        let name = owned_database_name(&url);
        assert_ne!(name, owned_database_name(&source));
        let actual: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&target.pool)
            .await
            .unwrap();
        assert_eq!(actual, name);
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'",
        )
        .fetch_one(&target.pool)
        .await
        .unwrap();
        assert_eq!(tables, 0, "restore target must be empty");
    }

    fn archive_command(tool: &str, raw: &str, fixture: &Fixture) -> Command {
        let url = url::Url::parse(raw).unwrap();
        assert!(matches!(url.host_str(), Some("127.0.0.1" | "[::1]")));
        let name = owned_database_name(&url);
        let host = url.host_str().unwrap().trim_matches(&['[', ']'][..]);
        let mut command = Command::new(tool);
        command
            .env_clear()
            .current_dir(&fixture.root)
            .env("HOME", &fixture.root)
            .env(
                "PATH",
                std::env::var_os("PATH").expect("PostgreSQL tools on PATH"),
            )
            .env("PGHOST", host)
            .env(
                "PGPORT",
                url.port().expect("explicit fixture port").to_string(),
            )
            .env("PGDATABASE", name)
            .env(
                "PGUSER",
                urlencoding::decode(url.username()).unwrap().into_owned(),
            )
            .env(
                "PGPASSWORD",
                urlencoding::decode(url.password().unwrap())
                    .unwrap()
                    .into_owned(),
            )
            .env("PGCONNECT_TIMEOUT", "5")
            .env("PGSSLMODE", "disable")
            .env("PGPASSFILE", "/dev/null");
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
            command.env("LD_LIBRARY_PATH", path);
        }
        command
    }

    fn dump_fixture(raw: &str, fixture: &Fixture, name: &str) -> PathBuf {
        let archive = fixture.file(name, b"");
        let output = archive_command("pg_dump", raw, fixture)
            .args([
                "--format=custom",
                "--no-owner",
                "--no-privileges",
                "--no-password",
                "--file",
            ])
            .arg(&archive)
            .output()
            .expect("pg_dump required");
        assert!(output.status.success(), "synthetic pg_dump failed");
        let meta = fs::metadata(&archive).unwrap();
        assert!(meta.len() > 0 && meta.permissions().mode() & 0o077 == 0);
        archive
    }

    fn restore_fixture(raw: &str, fixture: &Fixture, archive: &std::path::Path) {
        let url = url::Url::parse(raw).unwrap();
        let name = owned_database_name(&url);
        let output = archive_command("pg_restore", raw, fixture)
            .args([
                "--exit-on-error",
                "--single-transaction",
                "--no-owner",
                "--no-privileges",
                "--no-password",
                "--dbname",
                name,
            ])
            .arg(archive)
            .output()
            .expect("pg_restore required");
        assert!(output.status.success(), "synthetic pg_restore failed");
    }

    async fn ledger_fingerprint(pool: &PgPool) -> String {
        sqlx::query_scalar(
            "SELECT md5(coalesce(jsonb_agg(to_jsonb(m) ORDER BY version)::text,'[]')) FROM _sqlx_migrations m",
        ).fetch_one(pool).await.unwrap()
    }

    async fn assert_restored_encryption_policy(pool: &PgPool) {
        let before = fingerprint(pool).await;
        let required: bool = sqlx::query_scalar(
            "SELECT encryption_required FROM oauth_provider_credential_policy WHERE singleton = TRUE",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(required, "restored encryption policy must be enabled");

        for statement in [
            "UPDATE public.oauth_provider_credential_policy SET encryption_required = FALSE WHERE singleton = TRUE",
            "UPDATE public.oauth_providers SET client_secret_format = 'plaintext-v0', client_secret_value = 'synthetic-sensitive-downgrade' WHERE id = 'backup-enabled'",
            "DELETE FROM public.oauth_provider_credential_policy WHERE singleton = TRUE",
            "TRUNCATE public.oauth_provider_credential_policy",
        ] {
            let error = sqlx::query(statement).execute(pool).await
                .expect_err("restored policy must reject downgrade or removal");
            assert_eq!(error.as_database_error().and_then(|e| e.code()).as_deref(), Some("23514"));
            assert_eq!(fingerprint(pool).await, before);
        }
    }

    async fn verify_backup_secrets(pool: &PgPool, ring: &ProviderKeyring) {
        let rows = stored_envelopes(pool).await;
        assert_eq!(rows.len(), 2);
        for ((id, envelope, _), (expected_id, expected_secret)) in rows.iter().zip(
            [
                ("backup-enabled", "synthetic-sensitive-backup"),
                ("backup-disabled", ""),
            ]
            .into_iter()
            .rev(),
        ) {
            assert_eq!(id, expected_id);
            assert!(ring.decrypt(LegacyOAuth, id, envelope).unwrap().expose() == expected_secret);
        }
    }

    fn assert_rotation_check(
        fixture: &Fixture,
        raw: &str,
        active_key: &str,
        keys: &[(&str, u8)],
        active: u64,
        retained: u64,
    ) {
        let url = url::Url::parse(raw).unwrap();
        let name = owned_database_name(&url);
        let (mut command, _) = fixture.with_ring(raw, active_key, keys);
        let expected = rotation_snapshot(active_key, active, retained);
        assert_eq!(
            report(
                command
                    .args(["rotate-check", "--database", name])
                    .output()
                    .unwrap()
            ),
            json!({"before":expected,"after":expected,"rotated":0,"applied":false})
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL server"]
    async fn native_encrypted_backup_restores_across_rotation() {
        let source = isolated_pool().await;
        let pre = empty_database().await;
        let post = empty_database().await;
        let raw = source.raw.as_str();
        let name = source.name.as_str();
        let pre_raw = pre.raw.as_str();
        let post_raw = post.raw.as_str();
        let pre_url = url::Url::parse(pre_raw).unwrap();
        let post_url = url::Url::parse(post_raw).unwrap();
        assert_ne!(
            owned_database_name(&pre_url),
            owned_database_name(&post_url)
        );
        empty_restore_pool(raw, &pre).await;
        empty_restore_pool(raw, &post).await;
        let fixture = Fixture::new();
        let old_keys = [("backup-old", 17)];
        let new_keys = [("backup-new", 18)];
        let both = [("backup-old", 17), ("backup-new", 18)];
        let (_, old_ring) = fixture.with_ring(raw, "backup-old", &old_keys);
        let (_, new_ring) = fixture.with_ring(raw, "backup-new", &new_keys);

        seed_encrypted(
            &source.pool,
            &old_ring,
            "backup-enabled",
            "synthetic-sensitive-backup",
            true,
        )
        .await;
        seed_encrypted(&source.pool, &old_ring, "backup-disabled", "", false).await;
        sqlx::query("INSERT INTO users(id,username,email,password_hash) VALUES('backup-user','backup-user','backup@example.test','synthetic-hash')")
            .execute(&source.pool).await.unwrap();
        sqlx::query("INSERT INTO user_oauth_accounts(id,user_id,provider_id,provider_user_id) VALUES('backup-account','backup-user','backup-disabled','synthetic-subject')")
            .execute(&source.pool).await.unwrap();
        verify_backup_secrets(&source.pool, &old_ring).await;
        assert_rotation_check(&fixture, raw, "backup-old", &old_keys, 2, 0);
        let before = fingerprint(&source.pool).await;
        let metadata = metadata_fingerprint(&source.pool).await;
        let ledger = ledger_fingerprint(&source.pool).await;
        let before_archive = dump_fixture(raw, &fixture, "before.dump");

        let (mut command, _) = fixture.with_ring(raw, "backup-new", &both);
        assert_eq!(
            report(
                command
                    .args(rotation_args(name, "backup-new", 0, 2))
                    .output()
                    .unwrap()
            ),
            json!({"before":rotation_snapshot("backup-new",0,2),
                   "after":rotation_snapshot("backup-new",2,0),"rotated":2,"applied":true})
        );
        let after = fingerprint(&source.pool).await;
        assert_ne!(before, after);
        assert_eq!(metadata_fingerprint(&source.pool).await, metadata);
        assert_eq!(ledger_fingerprint(&source.pool).await, ledger);
        verify_backup_secrets(&source.pool, &new_ring).await;
        let after_archive = dump_fixture(raw, &fixture, "after.dump");

        restore_fixture(pre_raw, &fixture, &before_archive);
        restore_fixture(post_raw, &fixture, &after_archive);
        assert_eq!(fingerprint(&pre.pool).await, before);
        assert_eq!(fingerprint(&post.pool).await, after);
        for pool in [&pre.pool, &post.pool] {
            assert_eq!(metadata_fingerprint(pool).await, metadata);
            assert_eq!(ledger_fingerprint(pool).await, ledger);
            assert_restored_encryption_policy(pool).await;
        }

        // A restored pre-rotation backup needs the old key. Missing and wrong
        // material must fail authentication, not fall back to plaintext.
        for (target, active, keys) in [
            (pre_raw, "backup-new", new_keys.as_slice()),
            (pre_raw, "backup-old", &[("backup-old", 99)][..]),
            (post_raw, "backup-old", old_keys.as_slice()),
            (post_raw, "backup-new", &[("backup-new", 99)][..]),
        ] {
            let url = url::Url::parse(target).unwrap();
            let (mut command, _) = fixture.with_ring(target, active, keys);
            rejected(
                command
                    .args(["rotate-check", "--database", owned_database_name(&url)])
                    .output()
                    .unwrap(),
                "credential authentication failed",
            );
        }
        assert_rotation_check(&fixture, pre_raw, "backup-old", &old_keys, 2, 0);
        assert_rotation_check(&fixture, pre_raw, "backup-new", &both, 0, 2);
        assert_rotation_check(&fixture, post_raw, "backup-new", &new_keys, 2, 0);
        verify_backup_secrets(&pre.pool, &old_ring).await;
        verify_backup_secrets(&post.pool, &new_ring).await;
        assert_eq!(fingerprint(&pre.pool).await, before);
        assert_eq!(fingerprint(&post.pool).await, after);

        // Recover the old snapshot by rotating only its isolated target.
        let (mut command, _) = fixture.with_ring(pre_raw, "backup-new", &both);
        assert_eq!(
            report(
                command
                    .args(rotation_args(
                        owned_database_name(&pre_url),
                        "backup-new",
                        0,
                        2
                    ))
                    .output()
                    .unwrap()
            ),
            json!({"before":rotation_snapshot("backup-new",0,2),
                   "after":rotation_snapshot("backup-new",2,0),"rotated":2,"applied":true})
        );
        verify_backup_secrets(&pre.pool, &new_ring).await;
        assert_rotation_check(&fixture, pre_raw, "backup-new", &new_keys, 2, 0);
        assert_eq!(metadata_fingerprint(&pre.pool).await, metadata);
        assert_eq!(ledger_fingerprint(&pre.pool).await, ledger);
        let recovered = fingerprint(&pre.pool).await;
        for (target, url, pool, expected) in [
            (pre_raw, &pre_url, &pre.pool, &recovered),
            (post_raw, &post_url, &post.pool, &after),
        ] {
            let (mut command, _) = fixture.with_ring(target, "backup-new", &new_keys);
            let snapshot = rotation_snapshot("backup-new", 2, 0);
            assert_eq!(
                report(
                    command
                        .args(rotation_args(owned_database_name(url), "backup-new", 2, 0))
                        .output()
                        .unwrap()
                ),
                json!({"before":snapshot,"after":snapshot,"rotated":0,"applied":true})
            );
            assert_eq!(&fingerprint(pool).await, expected);
        }
        assert_eq!(fingerprint(&source.pool).await, after);
        assert_eq!(ledger_fingerprint(&source.pool).await, ledger);
        fixture.no_service_side_effects();
        pre.cleanup().await;
        post.cleanup().await;
        source.cleanup().await;
    }
}
