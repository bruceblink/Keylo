use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sqlx::postgres::PgPoolOptions;
use std::{ops::Deref, time::Duration};

/// 为存储契约创建并拥有新的 PostgreSQL 数据库。
/// 输入 URL 只标识 loopback 测试服务；测试不会复用或修改现有业务数据库。
struct StorageDatabase {
    pool: PgPool,
    admin: PgPool,
    url: String,
    name: String,
    cleaned: bool,
}

impl Deref for StorageDatabase {
    type Target = PgPool;

    fn deref(&self) -> &Self::Target {
        &self.pool
    }
}

impl StorageDatabase {
    async fn new() -> Self {
        let raw = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must identify a disposable PostgreSQL server");
        let mut url = url::Url::parse(&raw).expect("TEST_DATABASE_URL must be a valid URL");
        assert!(matches!(url.host_str(), Some("127.0.0.1" | "[::1]")));
        assert!(
            url.port().is_some(),
            "TEST_DATABASE_URL requires an explicit port"
        );
        assert!(url.query().is_none() && url.fragment().is_none());
        let name = format!("keylo_oauth_storage_{}", Uuid::new_v4().simple());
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
        .expect("create disposable OAuth storage database");
        url.set_path(&format!("/{name}"));
        let database_url = url.to_string();
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&database_url)
            .await
            .expect("connect to disposable OAuth storage database");
        Self {
            pool,
            admin,
            url: database_url,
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
        .expect("remove disposable OAuth storage database");
        self.admin.close().await;
    }
}

impl Drop for StorageDatabase {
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

fn ring(byte: u8, key_id: &str) -> ProviderKeyring {
    let config = serde_json::json!({
        "version":1, "active_key_id":key_id,
        "keys":[{"key_id":key_id,"key":URL_SAFE_NO_PAD.encode([byte;32])}]
    });
    ProviderKeyring::parse(&serde_json::to_vec(&config).unwrap()).unwrap()
}

async fn create(
    pool: &PgPool,
    name: &str,
    secret: &str,
    keyring: Option<&ProviderKeyring>,
) -> Result<OAuthProvider> {
    create_oauth_provider(
        pool,
        name,
        "synthetic-client",
        secret,
        "https://idp.example.test/authorize",
        "https://idp.example.test/token",
        "https://idp.example.test/userinfo",
        "profile",
        "https://keylo.example.test/callback",
        keyring,
    )
    .await
}

async fn replace_secret(
    pool: &PgPool,
    id: &str,
    secret: Option<&str>,
    keyring: Option<&ProviderKeyring>,
) -> Result<Option<OAuthProvider>> {
    update_oauth_provider(
        pool, id, None, None, secret, None, None, None, None, None, None, keyring,
    )
    .await
}

async fn required(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT encryption_required FROM oauth_provider_credential_policy WHERE singleton = TRUE",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn stored(pool: &PgPool, id: &str) -> (String, String) {
    sqlx::query_as(
        "SELECT client_secret_format, client_secret_value FROM oauth_providers WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn rejected_sql(pool: &PgPool, sql: &'static str, expected_code: &str) {
    let error = sqlx::query(sql).execute(pool).await.unwrap_err();
    assert!(error
        .as_database_error()
        .and_then(|e| e.code())
        .is_some_and(|c| c == expected_code));
}

#[path = "oauth_provider_storage_http_test_support.rs"]
mod http_test_support;

const HISTORICAL_SECRET: &str = "provider-secret:v1:legacy-literal";
const REPLACEMENT_SECRET: &str = "synthetic-replacement";

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server"]
async fn encrypted_provider_storage_upgrade_and_no_downgrade() {
    let database = StorageDatabase::new().await;
    let pool = database.pool.clone();
    let legacy = upgrade_legacy_storage(&pool).await;
    let keyring = ring(7, "active");
    let wrong = ring(8, "active");
    let missing = ring(9, "other");
    let first = "synthetic-encrypted-secret";

    assert_duplicate_create_rolls_back(&pool, &legacy, &keyring, first).await;
    activate_encryption_with_competing_writer(&pool, &keyring, first).await;
    let encrypted =
        assert_encrypted_create(&pool, &legacy, &keyring, &wrong, &missing, first).await;
    let replaced =
        verify_secret_replacement_and_database_guards(&pool, &legacy, &encrypted, &keyring, first)
            .await;
    verify_corruption_and_policy_guards(&pool, &replaced, &keyring, first).await;
    promote_legacy_record(&pool, &legacy, &keyring).await;
    http_test_support::exercise_authenticated_http_storage(&pool, &database.url, &keyring).await;
    database.cleanup().await;
}

async fn upgrade_legacy_storage(pool: &PgPool) -> OAuthProvider {
    let database_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let suffix = database_name
        .strip_prefix("keylo_oauth_storage_")
        .expect("Disposable database prefix required");
    assert_eq!(suffix.len(), 32);
    assert!(suffix
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(tables, 0, "Storage upgrade test requires an empty database");

    let full = sqlx::migrate!("./migrations");
    let prior = sqlx::migrate::Migrator::with_migrations(
        full.iter()
            .filter(|migration| migration.version < 20261213160000)
            .cloned()
            .collect(),
    );
    assert_eq!(prior.iter().count(), 45);
    prior.run(pool).await.unwrap();
    sqlx::query(
        "INSERT INTO oauth_providers
         (id,name,client_id,client_secret,authorization_url,token_url,user_info_url,scope,redirect_url,updated_at)
         VALUES ('legacy-provider','legacy-provider','legacy-client',$1,
         'https://idp.example.test/authorize','https://idp.example.test/token',
         'https://idp.example.test/userinfo','profile','https://keylo.example.test/callback','2026-01-01')",
    )
    .bind(HISTORICAL_SECRET)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id,username,email,password_hash)
         VALUES ('storage-user','storage-user','storage@example.test','synthetic-hash')",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_oauth_accounts (id,user_id,provider_id,provider_user_id)
         VALUES ('storage-account','storage-user','legacy-provider','synthetic-upstream')",
    )
    .execute(pool)
    .await
    .unwrap();
    crate::db::run_migrations(pool).await.unwrap();
    assert!(crate::db::migration_status(pool).await.unwrap().current);
    assert!(full.version_exists(20261213160000));
    let legacy = get_oauth_provider_by_id(pool, "legacy-provider")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored(pool, &legacy.id).await,
        (LEGACY_FORMAT.to_owned(), HISTORICAL_SECRET.to_owned())
    );
    assert_eq!(legacy.updated_at.to_string(), "2026-01-01 00:00:00");
    assert!(get_oauth_account_with_provider(pool, "storage-account")
        .await
        .unwrap()
        .is_some());
    assert!(!required(pool).await);
    assert_eq!(
        get_oauth_provider_exchange_secret(pool, &legacy, None)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        HISTORICAL_SECRET
    );
    rejected_sql(pool, "SELECT client_secret FROM oauth_providers", "42703").await;
    rejected_sql(
        pool,
        "UPDATE oauth_providers SET client_secret='synthetic-old-write' WHERE id='legacy-provider'",
        "42703",
    )
    .await;
    println!("PASS existing values, account links, revision and SQLx ledger preserved; old column readers/writers rejected");
    legacy
}

async fn assert_duplicate_create_rolls_back(
    pool: &PgPool,
    legacy: &OAuthProvider,
    keyring: &ProviderKeyring,
    first: &str,
) {
    assert!(create(pool, &legacy.name, first, Some(keyring))
        .await
        .is_err());
    assert!(!required(pool).await);
}

async fn activate_encryption_with_competing_writer(
    pool: &PgPool,
    keyring: &ProviderKeyring,
    first: &str,
) {
    let mut activation = pool.begin().await.unwrap();
    let envelope = keyring
        .encrypt(LegacyOAuth, "race-encrypted", first)
        .unwrap();
    sqlx::query(
        "INSERT INTO oauth_providers
         (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url)
         VALUES ('race-encrypted','race-encrypted','fixture',$1,'aes-256-gcm-v1',
         'https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback')",
    )
    .bind(envelope)
    .execute(&mut *activation)
    .await
    .unwrap();
    let mut competing = pool.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *competing)
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        sqlx::query(
            "INSERT INTO oauth_providers
             (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url)
             VALUES ('race-plaintext','race-plaintext','fixture','synthetic-plaintext','plaintext-v0',
             'https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback')",
        )
        .execute(&mut *competing)
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock')",
            )
            .bind(pid)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            assert!(
                !writer.is_finished(),
                "competing credential write must wait for policy lock"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("observe competing credential write waiting on PostgreSQL lock");
    activation.commit().await.unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), writer)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(error
        .as_database_error()
        .and_then(|database_error| database_error.code())
        .is_some_and(|code| code == "23514"));
    assert!(get_oauth_provider_by_id(pool, "race-plaintext")
        .await
        .unwrap()
        .is_none());
    assert!(delete_oauth_provider(pool, "race-encrypted").await.unwrap());
    assert!(required(pool).await);
    println!("PASS concurrent plaintext writer blocks on activation and is rejected after commit");
}

async fn assert_encrypted_create(
    pool: &PgPool,
    legacy: &OAuthProvider,
    keyring: &ProviderKeyring,
    wrong: &ProviderKeyring,
    missing: &ProviderKeyring,
    first: &str,
) -> OAuthProvider {
    let encrypted = create(pool, "encrypted-provider", first, Some(keyring))
        .await
        .unwrap();
    assert!(required(pool).await);
    let original = stored(pool, &encrypted.id).await;
    assert_eq!(original.0, ENCRYPTED_FORMAT);
    assert!(original.1.starts_with("provider-secret:v1:active:"));
    assert!(!original.1.contains(first));
    assert_eq!(
        get_oauth_provider_exchange_secret(pool, &encrypted, Some(keyring))
            .await
            .unwrap()
            .unwrap()
            .expose(),
        first
    );
    assert_eq!(
        get_oauth_provider_exchange_secret(pool, legacy, Some(keyring))
            .await
            .unwrap()
            .unwrap()
            .expose(),
        HISTORICAL_SECRET
    );
    assert!(get_oauth_provider_exchange_secret(pool, &encrypted, None)
        .await
        .is_err());
    assert!(get_oauth_provider_exchange_secret(pool, legacy, None)
        .await
        .is_err());
    assert!(
        get_oauth_provider_exchange_secret(pool, &encrypted, Some(wrong))
            .await
            .is_err()
    );
    assert!(
        get_oauth_provider_exchange_secret(pool, &encrypted, Some(missing))
            .await
            .is_err()
    );
    assert!(require_oauth_provider_keyring(pool, None).await.is_err());
    require_oauth_provider_keyring(pool, Some(keyring))
        .await
        .unwrap();
    println!(
        "PASS encrypted creation and atomic policy activation; wrong/missing keys fail closed"
    );
    encrypted
}

async fn verify_secret_replacement_and_database_guards(
    pool: &PgPool,
    legacy: &OAuthProvider,
    encrypted: &OAuthProvider,
    keyring: &ProviderKeyring,
    first: &str,
) -> OAuthProvider {
    let original = stored(pool, &encrypted.id).await;
    let metadata_only = replace_secret(pool, &encrypted.id, None, Some(keyring))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored(pool, &encrypted.id).await, original);
    assert!(
        get_oauth_provider_exchange_secret(pool, encrypted, Some(keyring))
            .await
            .unwrap()
            .is_none()
    );
    let replaced = replace_secret(
        pool,
        &metadata_only.id,
        Some(REPLACEMENT_SECRET),
        Some(keyring),
    )
    .await
    .unwrap()
    .unwrap();
    assert_ne!(stored(pool, &replaced.id).await.1, original.1);
    assert_eq!(
        get_oauth_provider_exchange_secret(pool, &replaced, Some(keyring))
            .await
            .unwrap()
            .unwrap()
            .expose(),
        REPLACEMENT_SECRET
    );
    assert_eq!(
        stored(pool, &legacy.id).await,
        (LEGACY_FORMAT.to_owned(), HISTORICAL_SECRET.to_owned())
    );
    assert!(create(pool, "denied-plaintext", first, None).await.is_err());
    assert!(replace_secret(pool, &legacy.id, Some(first), None)
        .await
        .is_err());
    rejected_sql(
        pool,
        "UPDATE oauth_providers SET client_secret_value='new-plaintext' WHERE id='legacy-provider'",
        "23514",
    )
    .await;
    rejected_sql(
        pool,
        "UPDATE oauth_providers SET client_secret_format='plaintext-v0',client_secret_value='downgraded' WHERE name='encrypted-provider'",
        "23514",
    )
    .await;
    rejected_sql(
        pool,
        "UPDATE oauth_providers SET id='changed-id' WHERE name='encrypted-provider'",
        "23514",
    )
    .await;
    rejected_sql(
        pool,
        "UPDATE oauth_providers SET client_secret_format='unknown' WHERE name='encrypted-provider'",
        "23514",
    )
    .await;
    println!("PASS metadata-only preservation, explicit replacement, immutable ID and database downgrade guards");
    replaced
}

async fn verify_corruption_and_policy_guards(
    pool: &PgPool,
    replaced: &OAuthProvider,
    keyring: &ProviderKeyring,
    first: &str,
) {
    sqlx::query(
        "UPDATE oauth_providers SET client_secret_value='synthetic-not-an-envelope' WHERE id=$1",
    )
    .bind(&replaced.id)
    .execute(pool)
    .await
    .unwrap();
    assert!(
        get_oauth_provider_exchange_secret(pool, replaced, Some(keyring))
            .await
            .is_err()
    );
    assert!(delete_oauth_provider(pool, &replaced.id).await.unwrap());
    assert!(required(pool).await);
    rejected_sql(
        pool,
        "UPDATE oauth_provider_credential_policy SET encryption_required=FALSE WHERE singleton",
        "23514",
    )
    .await;
    rejected_sql(
        pool,
        "DELETE FROM oauth_provider_credential_policy",
        "23514",
    )
    .await;
    rejected_sql(pool, "TRUNCATE oauth_provider_credential_policy", "23514").await;
    assert!(create(pool, "still-denied", first, None).await.is_err());
    assert!(require_oauth_provider_keyring(pool, None).await.is_err());
}

async fn promote_legacy_record(pool: &PgPool, legacy: &OAuthProvider, keyring: &ProviderKeyring) {
    let promoted = replace_secret(pool, &legacy.id, Some(REPLACEMENT_SECRET), Some(keyring))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored(pool, &promoted.id).await.0, ENCRYPTED_FORMAT);
    assert!(get_oauth_account_with_provider(pool, "storage-account")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        get_oauth_provider_exchange_secret(pool, &promoted, Some(keyring))
            .await
            .unwrap()
            .unwrap()
            .expose(),
        REPLACEMENT_SECRET
    );
    println!("PASS corrupt encrypted record fails closed; deleting last encrypted row does not deactivate policy; explicit replacement upgrades legacy row");
}
