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
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
        process::{Command, Output},
        time::Duration,
    };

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
            let mut url = url::Url::parse(raw_url).unwrap();
            let password = urlencoding::decode(url.password().unwrap())
                .unwrap()
                .into_owned();
            url.set_password(None).unwrap();
            url.set_query(Some("sslmode=disable"));
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            let raw = serde_json::to_vec(&json!({
                "version":1,"active_key_id":"fixture-key",
                "keys":[{"key_id":"fixture-key","key":URL_SAFE_NO_PAD.encode([byte;32])}]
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

    fn report(output: Output) -> Value {
        assert!(output.status.success(), "maintenance command failed");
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

    async fn isolated_pool() -> (PgPool, String, String) {
        let raw = std::env::var("TEST_DATABASE_URL").expect("isolated acceptance URL required");
        let url = url::Url::parse(&raw).unwrap();
        let host = url.host_str().unwrap();
        assert!(matches!(host, "127.0.0.1" | "[::1]"));
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&raw)
            .await
            .unwrap();
        let name: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let suffix = name
            .strip_prefix("keylo_oauth_acceptance_")
            .expect("owned fixture DB required");
        assert_eq!(suffix.len(), 32);
        assert!(suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(tables, 0, "test requires an empty disposable database");
        db::run_migrations(&pool).await.unwrap();
        (pool, raw, name)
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
    #[ignore = "requires a new disposable PostgreSQL acceptance database"]
    async fn native_migration_is_atomic_verified_and_idempotent() {
        let (pool, raw, name) = isolated_pool().await;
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
            ).bind(id).bind(secret).bind(active).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO users(id,username,email,password_hash) VALUES('fixture-user','fixture-user','fixture@example.test','synthetic-hash')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_oauth_accounts(id,user_id,provider_id,provider_user_id) VALUES('fixture-account','fixture-user','b-legacy','fixture-subject')").execute(&pool).await.unwrap();

        let before = snapshot(3, 0, false);
        let original = fingerprint(&pool).await;
        let (mut command, ring) = fixture.configured(&raw, 7);
        let checked = report(
            command
                .args(["check", "--database", &name])
                .output()
                .unwrap(),
        );
        assert_eq!(
            checked,
            json!({"before":snapshot_json(before),"after":snapshot_json(before),"migrated":0,"applied":false})
        );
        assert_eq!(fingerprint(&pool).await, original);
        assert_eq!(
            migrate_oauth_provider_credentials(
                &pool,
                &ring,
                "wrong-database",
                ProviderMigrationMode::Check
            )
            .await,
            Err(ProviderMigrationError::TargetMismatch)
        );

        // An incomplete/failed migration ledger must not be repaired or ignored.
        sqlx::query("UPDATE _sqlx_migrations SET success=FALSE WHERE version=20261213160000")
            .execute(&pool)
            .await
            .unwrap();
        let (mut command, _) = fixture.configured(&raw, 7);
        rejected(
            command
                .args(["check", "--database", &name])
                .output()
                .unwrap(),
            "exact successful SQLx ledger",
        );
        sqlx::query("UPDATE _sqlx_migrations SET success=TRUE WHERE version=20261213160000")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool).await, original);

        let (mut command, _) = fixture.configured(&raw, 7);
        rejected(
            command
                .args(apply_args(&name, snapshot(2, 1, false)))
                .output()
                .unwrap(),
            "aggregate expectation changed",
        );
        assert_eq!(fingerprint(&pool).await, original);

        // A concurrent provider writer holds ROW EXCLUSIVE; maintenance
        // must fail promptly instead of taking a partial snapshot.
        let mut writer = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE public.oauth_providers IN ROW EXCLUSIVE MODE")
            .execute(&mut *writer)
            .await
            .unwrap();
        let (mut command, _) = fixture.configured(&raw, 7);
        rejected(
            command.args(apply_args(&name, before)).output().unwrap(),
            "locks unavailable",
        );
        writer.rollback().await.unwrap();
        assert_eq!(fingerprint(&pool).await, original);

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
        .execute(&pool)
        .await
        .unwrap();
        let (mut command, _) = fixture.configured(&raw, 7);
        rejected(
            command.args(apply_args(&name, before)).output().unwrap(),
            "rejected or rolled back",
        );
        let observed: bool =
            sqlx::query_scalar("SELECT is_called FROM public.fixture_migration_probe")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            observed,
            "first write must have actually reached the trigger"
        );
        assert_eq!(fingerprint(&pool).await, original);
        sqlx::raw_sql("DROP TRIGGER zz_fixture_fail_second ON public.oauth_providers; DROP FUNCTION public.fixture_fail_second(); DROP SEQUENCE public.fixture_migration_probe;")
            .execute(&pool).await.unwrap();

        // An oversized historical value fails preflight without fetching or
        // partially changing other records.
        sqlx::query(
            "UPDATE oauth_providers SET client_secret_value=repeat('x',4097) WHERE id='a-legacy'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let oversized = fingerprint(&pool).await;
        let (mut command, _) = fixture.configured(&raw, 7);
        rejected(
            command.args(apply_args(&name, before)).output().unwrap(),
            "rejected or rolled back",
        );
        assert_eq!(fingerprint(&pool).await, oversized);
        sqlx::query("UPDATE oauth_providers SET client_secret_value=$1 WHERE id='a-legacy'")
            .bind(historical[0].1)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool).await, original);

        let encrypted = db::create_oauth_provider(
            &pool,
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
        .fetch_one(&pool)
        .await
        .unwrap();
        let mixed = snapshot(3, 1, true);
        let mixed_before = fingerprint(&pool).await;
        let (mut wrong, _) = fixture.configured(&raw, 8);
        rejected(
            wrong.args(apply_args(&name, mixed)).output().unwrap(),
            "credential authentication failed",
        );
        assert_eq!(fingerprint(&pool).await, mixed_before);
        sqlx::query("UPDATE oauth_providers SET client_secret_value='synthetic-sensitive-corrupt' WHERE id=$1").bind(&encrypted.id).execute(&pool).await.unwrap();
        let corrupt = fingerprint(&pool).await;
        let (mut command, _) = fixture.configured(&raw, 7);
        rejected(
            command.args(apply_args(&name, mixed)).output().unwrap(),
            "credential authentication failed",
        );
        assert_eq!(fingerprint(&pool).await, corrupt);
        sqlx::query("UPDATE oauth_providers SET client_secret_value=$1 WHERE id=$2")
            .bind(&existing.0)
            .bind(&encrypted.id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(fingerprint(&pool).await, mixed_before);

        let metadata = metadata_fingerprint(&pool).await;
        let (mut command, _) = fixture.configured(&raw, 7);
        let done = report(command.args(apply_args(&name, mixed)).output().unwrap());
        let after = snapshot(0, 4, true);
        assert_eq!(
            done,
            json!({"before":snapshot_json(mixed),"after":snapshot_json(after),"migrated":3,"applied":true})
        );
        assert_eq!(metadata_fingerprint(&pool).await, metadata);
        for (id, secret, active) in historical {
            let row:(String,String,bool,bool)=sqlx::query_as("SELECT client_secret_format,client_secret_value,active,updated_at>'2026-01-01' FROM oauth_providers WHERE id=$1").bind(id).fetch_one(&pool).await.unwrap();
            assert_eq!(row.0, "aes-256-gcm-v1");
            assert!(ring.decrypt(LegacyOAuth, id, &row.1).unwrap().expose() == secret);
            assert_eq!(row.2, active);
            assert!(row.3, "converted provider revision must advance");
        }
        let retained: (String, chrono::NaiveDateTime) = sqlx::query_as(
            "SELECT client_secret_value,updated_at FROM oauth_providers WHERE id=$1",
        )
        .bind(&encrypted.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            retained == existing,
            "already encrypted row must not change"
        );
        let final_fingerprint = fingerprint(&pool).await;
        let (mut command, _) = fixture.configured(&raw, 7);
        let repeated = report(command.args(apply_args(&name, after)).output().unwrap());
        assert_eq!(
            repeated,
            json!({"before":snapshot_json(after),"after":snapshot_json(after),"migrated":0,"applied":true})
        );
        assert_eq!(fingerprint(&pool).await, final_fingerprint);
        let (mut command, _) = fixture.configured(&raw, 7);
        let checked = report(
            command
                .args(["check", "--database", &name])
                .output()
                .unwrap(),
        );
        assert_eq!(checked["after"], snapshot_json(after));
        fixture.no_service_side_effects();
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires a new disposable PostgreSQL acceptance database"]
    async fn native_empty_migration_explicitly_seals_policy() {
        let (pool, raw, name) = isolated_pool().await;
        let fixture = Fixture::new();
        let before = snapshot(0, 0, false);
        let after = snapshot(0, 0, true);
        let (mut command, _) = fixture.configured(&raw, 7);
        let checked = report(
            command
                .args(["check", "--database", &name])
                .output()
                .unwrap(),
        );
        assert_eq!(checked["before"], snapshot_json(before));
        let (mut command, _) = fixture.configured(&raw, 7);
        let done = report(command.args(apply_args(&name, before)).output().unwrap());
        assert_eq!(
            done,
            json!({"before":snapshot_json(before),"after":snapshot_json(after),"migrated":0,"applied":true})
        );
        let current = fingerprint(&pool).await;
        let (mut command, _) = fixture.configured(&raw, 7);
        let repeated = report(command.args(apply_args(&name, after)).output().unwrap());
        assert_eq!(repeated["after"], snapshot_json(after));
        assert_eq!(fingerprint(&pool).await, current);
        fixture.no_service_side_effects();
        pool.close().await;
    }
}
