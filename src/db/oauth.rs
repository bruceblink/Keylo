use anyhow::Result;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::models::*;
use crate::provider_credentials::{ProviderCredentialDomain::LegacyOAuth, ProviderKeyring};

const LEGACY_FORMAT: &str = "plaintext-v0";
const ENCRYPTED_FORMAT: &str = "aes-256-gcm-v1";

/// OAuth provider and linked-account tables are platform-owned legacy tables.
/// Every production read/write must select Global scope on the same transaction
/// before touching them. This prevents a pooled connection from inheriting an
/// unrelated request-local Tenant setting when RLS is enabled later.
async fn begin_oauth_global_transaction<'a>(pool: &'a PgPool) -> Result<Transaction<'a, Postgres>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    Ok(transaction)
}

fn credential_for_write(
    provider_id: &str,
    secret: &str,
    keyring: Option<&ProviderKeyring>,
) -> Result<(String, &'static str)> {
    match keyring {
        Some(keyring) => Ok((
            keyring.encrypt(LegacyOAuth, provider_id, secret)?,
            ENCRYPTED_FORMAT,
        )),
        None => Ok((secret.to_owned(), LEGACY_FORMAT)),
    }
}

/// The durable policy is not inferred from row count or credential prefixes.
pub async fn require_oauth_provider_keyring(
    pool: &PgPool,
    keyring: Option<&ProviderKeyring>,
) -> Result<()> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let required = sqlx::query_scalar::<_, bool>(
        "SELECT encryption_required FROM oauth_provider_credential_policy WHERE singleton = TRUE",
    )
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    anyhow::ensure!(
        !required || keyring.is_some(),
        "OAuth provider credential encryption requires the configured keyring"
    );
    Ok(())
}

/// OAuth提供商相关数据库操作
fn validate_https_url(label: &str, url: &str) -> Result<()> {
    if !url.starts_with("https://") {
        anyhow::bail!("{} must use the https scheme", label);
    }
    Ok(())
}

/// 创建OAuth提供商
#[allow(clippy::too_many_arguments)]
pub async fn create_oauth_provider(
    pool: &PgPool,
    name: &str,
    client_id: &str,
    client_secret: &str,
    authorization_url: &str,
    token_url: &str,
    user_info_url: &str,
    scope: &str,
    redirect_url: &str,
    keyring: Option<&ProviderKeyring>,
) -> Result<OAuthProvider> {
    validate_https_url("authorization_url", authorization_url)?;
    validate_https_url("token_url", token_url)?;
    validate_https_url("user_info_url", user_info_url)?;

    let id = Uuid::new_v4().to_string();
    require_oauth_provider_keyring(pool, keyring).await?;
    let (stored_secret, secret_format) = credential_for_write(&id, client_secret, keyring)?;
    let now = chrono::Local::now().naive_utc();
    let mut transaction = begin_oauth_global_transaction(pool).await?;

    let provider = sqlx::query_as::<_, OAuthProvider>(
        r#"
        INSERT INTO oauth_providers (
            id, name, client_id, client_secret_value, authorization_url,
            token_url, user_info_url, scope, redirect_url, active, created_at, updated_at,
            client_secret_format
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING id, name, client_id, authorization_url,
                  token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(client_id)
    .bind(stored_secret)
    .bind(authorization_url)
    .bind(token_url)
    .bind(user_info_url)
    .bind(scope)
    .bind(redirect_url)
    .bind(true)
    .bind(now)
    .bind(now)
    .bind(secret_format)
    .fetch_one(&mut *transaction)
    .await?;

    transaction.commit().await?;

    Ok(provider)
}

/// 获取所有OAuth提供商
pub async fn get_all_oauth_providers(pool: &PgPool) -> Result<Vec<OAuthProvider>> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let providers = sqlx::query_as::<_, OAuthProvider>(
        "SELECT id, name, client_id, authorization_url,
                token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
         FROM oauth_providers WHERE active = TRUE ORDER BY name",
    )
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(providers)
}

/// 根据ID获取OAuth提供商
pub async fn get_oauth_provider_by_id(
    pool: &PgPool,
    provider_id: &str,
) -> Result<Option<OAuthProvider>> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let provider = sqlx::query_as::<_, OAuthProvider>(
        "SELECT id, name, client_id, authorization_url,
                token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
         FROM oauth_providers WHERE id = $1 AND active = TRUE",
    )
    .bind(provider_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(provider)
}

/// 根据名称获取OAuth提供商
pub async fn get_oauth_provider_by_name(
    pool: &PgPool,
    name: &str,
) -> Result<Option<OAuthProvider>> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let provider = sqlx::query_as::<_, OAuthProvider>(
        "SELECT id, name, client_id, authorization_url,
                token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
         FROM oauth_providers WHERE name = $1 AND active = TRUE",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(provider)
}

/// Load the credential only after the callback has validated its transaction
/// and outcome. Reject a disabled, removed or changed provider rather than
/// pairing older metadata with a newer credential.
pub(crate) async fn get_oauth_provider_exchange_secret(
    pool: &PgPool,
    provider: &OAuthProvider,
    keyring: Option<&ProviderKeyring>,
) -> Result<Option<OAuthProviderSecret>> {
    if !provider.active {
        return Ok(None);
    }
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    // Read the policy and credential in the same statement/snapshot. Missing
    // policy rows are errors, not permission to return legacy plaintext.
    let stored = sqlx::query_as::<_, (String, String, Option<bool>)>(
        "SELECT client_secret_format, client_secret_value,
                (SELECT encryption_required FROM oauth_provider_credential_policy WHERE singleton = TRUE)
         FROM oauth_providers WHERE id = $1 AND updated_at = $2 AND active = TRUE",
    )
    .bind(&provider.id)
    .bind(provider.updated_at)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;
    let Some((format, value, required)) = stored else {
        return Ok(None);
    };
    anyhow::ensure!(
        required.is_some_and(|required| !required || keyring.is_some()),
        "OAuth provider credential keyring or storage policy unavailable"
    );
    // Only the explicit persisted discriminator selects the legacy path.
    // Failed authentication, missing keys, and malformed envelopes never do.
    let secret = match format.as_str() {
        LEGACY_FORMAT => value,
        ENCRYPTED_FORMAT => keyring
            .ok_or_else(|| anyhow::anyhow!("OAuth provider credential keyring is required"))?
            .decrypt(LegacyOAuth, &provider.id, &value)?
            .into_string(),
        _ => anyhow::bail!("Unsupported OAuth provider credential storage format"),
    };
    Ok(Some(OAuthProviderSecret::new(secret)))
}

/// 更新OAuth提供商
#[allow(clippy::too_many_arguments)]
pub async fn update_oauth_provider(
    pool: &PgPool,
    provider_id: &str,
    name: Option<&str>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    authorization_url: Option<&str>,
    token_url: Option<&str>,
    user_info_url: Option<&str>,
    scope: Option<&str>,
    redirect_url: Option<&str>,
    active: Option<bool>,
    keyring: Option<&ProviderKeyring>,
) -> Result<Option<OAuthProvider>> {
    let now = chrono::Local::now().naive_utc();

    if let Some(u) = authorization_url {
        validate_https_url("authorization_url", u)?;
    }
    if let Some(u) = token_url {
        validate_https_url("token_url", u)?;
    }
    if let Some(u) = user_info_url {
        validate_https_url("user_info_url", u)?;
    }

    require_oauth_provider_keyring(pool, keyring).await?;
    let (stored_secret, secret_format) = match client_secret {
        Some(secret) => {
            let (value, format) = credential_for_write(provider_id, secret, keyring)?;
            (Some(value), Some(format))
        }
        None => (None, None),
    };
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let provider = sqlx::query_as::<_, OAuthProvider>(
        r#"
        UPDATE oauth_providers
        SET name = COALESCE($2, name),
            client_id = COALESCE($3, client_id),
            client_secret_value = COALESCE($4, client_secret_value),
            client_secret_format = COALESCE($12, client_secret_format),
            authorization_url = COALESCE($5, authorization_url),
            token_url = COALESCE($6, token_url),
            user_info_url = COALESCE($7, user_info_url),
            scope = COALESCE($8, scope),
            redirect_url = COALESCE($9, redirect_url),
            active = COALESCE($10, active),
            updated_at = GREATEST($11::timestamp, updated_at + INTERVAL '1 microsecond')
        WHERE id = $1
        RETURNING id, name, client_id, authorization_url,
                  token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
        "#,
    )
    .bind(provider_id)
    .bind(name)
    .bind(client_id)
    .bind(stored_secret)
    .bind(authorization_url)
    .bind(token_url)
    .bind(user_info_url)
    .bind(scope)
    .bind(redirect_url)
    .bind(active)
    .bind(now)
    .bind(secret_format)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(provider)
}

/// 删除OAuth提供商
pub async fn delete_oauth_provider(pool: &PgPool, provider_id: &str) -> Result<bool> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let result = sqlx::query("DELETE FROM oauth_providers WHERE id = $1")
        .bind(provider_id)
        .execute(&mut *transaction)
        .await?;
    let deleted = result.rows_affected() > 0;
    transaction.commit().await?;

    Ok(deleted)
}

/// Link an OAuth identity without retaining upstream access or refresh tokens.
pub async fn link_oauth_account(
    pool: &PgPool,
    user_id: &str,
    provider_id: &str,
    provider_user_id: &str,
    provider_username: Option<&str>,
    provider_email: Option<&str>,
) -> Result<UserOAuthAccount> {
    let id = Uuid::new_v4().to_string();
    let now = chrono::Local::now().naive_utc();
    let mut transaction = begin_oauth_global_transaction(pool).await?;

    let account = sqlx::query_as::<_, UserOAuthAccount>(
        r#"
        INSERT INTO user_oauth_accounts (
            id, user_id, provider_id, provider_user_id, provider_username,
            provider_email, linked_at, last_login_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
        RETURNING id, user_id, provider_id, provider_user_id, provider_username,
                  provider_email, token_expires_at, linked_at, last_login_at
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(provider_id)
    .bind(provider_user_id)
    .bind(provider_username)
    .bind(provider_email)
    .bind(now)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(account)
}

/// Record a login without reading or changing previously retained credentials.
pub async fn record_oauth_account_login(
    pool: &PgPool,
    account_id: &str,
) -> Result<Option<UserOAuthAccount>> {
    let now = chrono::Local::now().naive_utc();
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let account = sqlx::query_as::<_, UserOAuthAccount>(
        r#"
        UPDATE user_oauth_accounts
        SET last_login_at = $2
        WHERE id = $1
        RETURNING id, user_id, provider_id, provider_user_id, provider_username,
                  provider_email, token_expires_at, linked_at, last_login_at
        "#,
    )
    .bind(account_id)
    .bind(now)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(account)
}

/// 根据提供商用户ID查找OAuth账户
pub async fn find_oauth_account_by_provider_user_id(
    pool: &PgPool,
    provider_id: &str,
    provider_user_id: &str,
) -> Result<Option<UserOAuthAccount>> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let account = sqlx::query_as::<_, UserOAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, provider_username,
                provider_email, token_expires_at,
                linked_at, last_login_at
         FROM user_oauth_accounts
         WHERE provider_id = $1 AND provider_user_id = $2",
    )
    .bind(provider_id)
    .bind(provider_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(account)
}

/// 获取用户的所有OAuth账户
pub async fn get_user_oauth_accounts(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<UserOAuthAccount>> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let accounts = sqlx::query_as::<_, UserOAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, provider_username,
                provider_email, token_expires_at,
                linked_at, last_login_at
         FROM user_oauth_accounts
         WHERE user_id = $1
         ORDER BY linked_at DESC",
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(accounts)
}

/// 取消关联OAuth账户
pub async fn unlink_oauth_account(pool: &PgPool, user_id: &str, provider_id: &str) -> Result<bool> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let result =
        sqlx::query("DELETE FROM user_oauth_accounts WHERE user_id = $1 AND provider_id = $2")
            .bind(user_id)
            .bind(provider_id)
            .execute(&mut *transaction)
            .await?;
    let unlinked = result.rows_affected() > 0;
    transaction.commit().await?;

    Ok(unlinked)
}

/// 获取OAuth账户的提供商信息
pub async fn get_oauth_account_with_provider(
    pool: &PgPool,
    account_id: &str,
) -> Result<Option<(UserOAuthAccount, OAuthProvider)>> {
    let mut transaction = begin_oauth_global_transaction(pool).await?;
    let result = sqlx::query(
        r#"
        SELECT
            uoa.id, uoa.user_id, uoa.provider_id, uoa.provider_user_id, uoa.provider_username,
            uoa.provider_email, uoa.token_expires_at,
            uoa.linked_at, uoa.last_login_at,
            op.name as provider_name, op.client_id, op.authorization_url,
            op.token_url, op.user_info_url, op.scope, op.redirect_url, op.active,
            op.created_at as provider_created_at, op.updated_at as provider_updated_at
        FROM user_oauth_accounts uoa
        INNER JOIN oauth_providers op ON uoa.provider_id = op.id
        WHERE uoa.id = $1 AND op.active = TRUE
        "#,
    )
    .bind(account_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let account_with_provider = match result {
        Some(row) => {
            let provider_id: String = row.get("provider_id");
            let account = UserOAuthAccount {
                id: row.get("id"),
                user_id: row.get("user_id"),
                provider_id: provider_id.clone(),
                provider_user_id: row.get("provider_user_id"),
                provider_username: row.get("provider_username"),
                provider_email: row.get("provider_email"),
                token_expires_at: row.get("token_expires_at"),
                linked_at: row.get("linked_at"),
                last_login_at: row.get("last_login_at"),
            };

            let provider = OAuthProvider {
                id: provider_id,
                name: row.get("provider_name"),
                client_id: row.get("client_id"),
                authorization_url: row.get("authorization_url"),
                token_url: row.get("token_url"),
                user_info_url: row.get("user_info_url"),
                scope: row.get("scope"),
                redirect_url: row.get("redirect_url"),
                active: row.get("active"),
                created_at: row.get("provider_created_at"),
                updated_at: row.get("provider_updated_at"),
            };

            Some((account, provider))
        }
        None => None,
    };
    transaction.commit().await?;
    Ok(account_with_provider)
}

#[cfg(test)]
mod provider_projection_tests {
    use super::*;

    // Requires a disposable CI or explicitly isolated local database.
    // Only this test's randomly named provider is modified.
    #[tokio::test]
    #[ignore = "requires explicitly isolated PostgreSQL TEST_DATABASE_URL"]
    async fn provider_metadata_and_exchange_revision() {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("Provider projection acceptance requires TEST_DATABASE_URL");
        let pool = crate::db::init_db_pool(&url)
            .await
            .expect("Connect to isolated provider fixture database");
        crate::db::run_migrations(&pool)
            .await
            .expect("Apply actual SQLx migrations");
        let name = format!("projection-fixture-{}", Uuid::new_v4().simple());
        let first = "synthetic-initial-provider-secret";
        let next = "synthetic-replacement-provider-secret";
        let provider = create_oauth_provider(
            &pool,
            &name,
            "fixture-client",
            first,
            "https://idp.example.test/authorize",
            "https://idp.example.test/token",
            "https://idp.example.test/userinfo",
            "profile",
            "https://keylo.example.test/callback",
            None,
        )
        .await
        .expect("Create only the synthetic provider");
        let id = provider.id.clone();
        fn assert_metadata(provider: &OAuthProvider) {
            let value = serde_json::to_value(provider).unwrap();
            let expected = [
                "id",
                "name",
                "client_id",
                "authorization_url",
                "token_url",
                "user_info_url",
                "scope",
                "redirect_url",
                "active",
                "created_at",
                "updated_at",
            ];
            let object = value.as_object().unwrap();
            assert_eq!(object.len(), expected.len());
            assert!(expected.iter().all(|field| object.contains_key(*field)));
            assert!(!format!("{provider:?}").contains("synthetic-initial-provider-secret"));
            assert!(!value
                .to_string()
                .contains("synthetic-replacement-provider-secret"));
        }

        assert_metadata(&provider);
        let by_name = get_oauth_provider_by_name(&pool, &name)
            .await
            .unwrap()
            .unwrap();
        assert_metadata(&by_name);
        let by_id = get_oauth_provider_by_id(&pool, &id).await.unwrap().unwrap();
        assert_metadata(&by_id);
        let all = get_all_oauth_providers(&pool).await.unwrap();
        assert_metadata(all.iter().find(|item| item.id == id).unwrap());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &provider, None)
                .await
                .unwrap()
                .unwrap()
                .expose()
                == first
        );

        let renamed = update_oauth_provider(
            &pool,
            &id,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("profile email"),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_metadata(&renamed);
        assert!(renamed.updated_at > provider.updated_at);
        assert!(get_oauth_provider_exchange_secret(&pool, &provider, None)
            .await
            .unwrap()
            .is_none());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &renamed, None)
                .await
                .unwrap()
                .unwrap()
                .expose()
                == first
        );

        let rotated = update_oauth_provider(
            &pool,
            &id,
            None,
            None,
            Some(next),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_metadata(&rotated);
        assert!(get_oauth_provider_exchange_secret(&pool, &renamed, None)
            .await
            .unwrap()
            .is_none());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &rotated, None)
                .await
                .unwrap()
                .unwrap()
                .expose()
                == next
        );

        let disabled = update_oauth_provider(
            &pool,
            &id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(false),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_metadata(&disabled);
        assert!(get_oauth_provider_by_name(&pool, &name)
            .await
            .unwrap()
            .is_none());
        assert!(get_oauth_provider_exchange_secret(&pool, &rotated, None)
            .await
            .unwrap()
            .is_none());
        assert!(get_oauth_provider_exchange_secret(&pool, &disabled, None)
            .await
            .unwrap()
            .is_none());
        let enabled = update_oauth_provider(
            &pool,
            &id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(true),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            get_oauth_provider_exchange_secret(&pool, &enabled, None)
                .await
                .unwrap()
                .unwrap()
                .expose()
                == next
        );
        assert!(get_oauth_provider_exchange_secret(&pool, &rotated, None)
            .await
            .unwrap()
            .is_none());
        assert!(delete_oauth_provider(&pool, &id).await.unwrap());
        assert!(get_oauth_provider_exchange_secret(&pool, &enabled, None)
            .await
            .unwrap()
            .is_none());
        pool.close().await;
    }
}

#[cfg(test)]
mod provider_storage_tests {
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
        sqlx::query_scalar("SELECT encryption_required FROM oauth_provider_credential_policy WHERE singleton = TRUE")
            .fetch_one(pool).await.unwrap()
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

    /// This test owns an empty, randomly named database and permanently
    /// activates that database's test policy.
    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL server"]
    async fn encrypted_provider_storage_upgrade_and_no_downgrade() {
        let database = StorageDatabase::new().await;
        let url = database.url.as_str();
        let pool = database.pool.clone();
        let database_name: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let suffix = database_name
            .strip_prefix("keylo_oauth_storage_")
            .expect("Disposable database prefix required");
        assert_eq!(suffix.len(), 32);
        assert!(suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(tables, 0, "Storage upgrade test requires an empty database");

        let full = sqlx::migrate!("./migrations");
        let prior = sqlx::migrate::Migrator::with_migrations(
            full.iter()
                .filter(|m| m.version < 20261213160000)
                .cloned()
                .collect(),
        );
        assert_eq!(prior.iter().count(), 45);
        prior.run(&pool).await.unwrap();
        // A legacy value resembling an envelope must remain literal by marker.
        let historical = "provider-secret:v1:legacy-literal";
        sqlx::query(
            "INSERT INTO oauth_providers
            (id,name,client_id,client_secret,authorization_url,token_url,user_info_url,scope,redirect_url,updated_at)
            VALUES ('legacy-provider','legacy-provider','legacy-client',$1,
            'https://idp.example.test/authorize','https://idp.example.test/token',
            'https://idp.example.test/userinfo','profile','https://keylo.example.test/callback','2026-01-01')"
        ).bind(historical).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO users (id,username,email,password_hash) VALUES ('storage-user','storage-user','storage@example.test','synthetic-hash')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_oauth_accounts (id,user_id,provider_id,provider_user_id) VALUES ('storage-account','storage-user','legacy-provider','synthetic-upstream')")
            .execute(&pool).await.unwrap();
        crate::db::run_migrations(&pool).await.unwrap();
        assert!(crate::db::migration_status(&pool).await.unwrap().current);
        assert!(full.version_exists(20261213160000));
        let legacy = get_oauth_provider_by_id(&pool, "legacy-provider")
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored(&pool, &legacy.id).await == (LEGACY_FORMAT.to_owned(), historical.to_owned())
        );
        assert_eq!(legacy.updated_at.to_string(), "2026-01-01 00:00:00");
        assert!(get_oauth_account_with_provider(&pool, "storage-account")
            .await
            .unwrap()
            .is_some());
        assert!(!required(&pool).await);
        assert!(
            get_oauth_provider_exchange_secret(&pool, &legacy, None)
                .await
                .unwrap()
                .unwrap()
                .expose()
                == historical
        );
        rejected_sql(&pool, "SELECT client_secret FROM oauth_providers", "42703").await;
        rejected_sql(&pool,"UPDATE oauth_providers SET client_secret='synthetic-old-write' WHERE id='legacy-provider'","42703").await;
        println!("PASS existing values, account links, revision and SQLx ledger preserved; old column readers/writers rejected");

        let keyring = ring(7, "active");
        let wrong = ring(8, "active");
        let missing = ring(9, "other");
        let first = "synthetic-encrypted-secret";
        // The BEFORE trigger runs before uniqueness checking; an aborted
        // INSERT must roll back both the row and policy activation.
        assert!(create(&pool, &legacy.name, first, Some(&keyring))
            .await
            .is_err());
        assert!(!required(&pool).await);
        // Observe a real conflicting PostgreSQL lock before committing the
        // encryption activation. This tests the DB guard independently of the
        // application's preliminary policy read, which alone cannot stop races.
        let mut activation = pool.begin().await.unwrap();
        let envelope = keyring
            .encrypt(LegacyOAuth, "race-encrypted", first)
            .unwrap();
        sqlx::query(
            "INSERT INTO oauth_providers
             (id,name,client_id,client_secret_value,client_secret_format,authorization_url,token_url,user_info_url,scope,redirect_url)
             VALUES ('race-encrypted','race-encrypted','fixture',$1,'aes-256-gcm-v1',
             'https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback')"
        ).bind(envelope).execute(&mut *activation).await.unwrap();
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
                 'https://idp.example.test/auth','https://idp.example.test/token','https://idp.example.test/user','profile','https://keylo.example.test/callback')"
            ).execute(&mut *competing).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock')"
                ).bind(pid).fetch_one(&pool).await.unwrap();
                if blocked { break; }
                assert!(!writer.is_finished(), "competing credential write must wait for policy lock");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }).await.expect("observe competing credential write waiting on PostgreSQL lock");
        activation.commit().await.unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error
            .as_database_error()
            .and_then(|e| e.code())
            .is_some_and(|c| c == "23514"));
        assert!(get_oauth_provider_by_id(&pool, "race-plaintext")
            .await
            .unwrap()
            .is_none());
        assert!(delete_oauth_provider(&pool, "race-encrypted")
            .await
            .unwrap());
        assert!(required(&pool).await);
        println!(
            "PASS concurrent plaintext writer blocks on activation and is rejected after commit"
        );

        let encrypted = create(&pool, "encrypted-provider", first, Some(&keyring))
            .await
            .unwrap();
        assert!(required(&pool).await);
        let original = stored(&pool, &encrypted.id).await;
        assert_eq!(original.0, ENCRYPTED_FORMAT);
        assert!(original.1.starts_with("provider-secret:v1:active:"));
        assert!(!original.1.contains(first));
        assert!(
            get_oauth_provider_exchange_secret(&pool, &encrypted, Some(&keyring))
                .await
                .unwrap()
                .unwrap()
                .expose()
                == first
        );
        assert!(
            get_oauth_provider_exchange_secret(&pool, &legacy, Some(&keyring))
                .await
                .unwrap()
                .unwrap()
                .expose()
                == historical
        );
        assert!(get_oauth_provider_exchange_secret(&pool, &encrypted, None)
            .await
            .is_err());
        assert!(get_oauth_provider_exchange_secret(&pool, &legacy, None)
            .await
            .is_err());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &encrypted, Some(&wrong))
                .await
                .is_err()
        );
        assert!(
            get_oauth_provider_exchange_secret(&pool, &encrypted, Some(&missing))
                .await
                .is_err()
        );
        assert!(require_oauth_provider_keyring(&pool, None).await.is_err());
        require_oauth_provider_keyring(&pool, Some(&keyring))
            .await
            .unwrap();
        println!(
            "PASS encrypted creation and atomic policy activation; wrong/missing keys fail closed"
        );

        let metadata_only = replace_secret(&pool, &encrypted.id, None, Some(&keyring))
            .await
            .unwrap()
            .unwrap();
        assert!(stored(&pool, &encrypted.id).await == original);
        assert!(
            get_oauth_provider_exchange_secret(&pool, &encrypted, Some(&keyring))
                .await
                .unwrap()
                .is_none()
        );
        let second = "synthetic-replacement";
        let replaced = replace_secret(&pool, &metadata_only.id, Some(second), Some(&keyring))
            .await
            .unwrap()
            .unwrap();
        assert!(stored(&pool, &replaced.id).await.1 != original.1);
        assert!(
            get_oauth_provider_exchange_secret(&pool, &replaced, Some(&keyring))
                .await
                .unwrap()
                .unwrap()
                .expose()
                == second
        );
        assert!(
            stored(&pool, &legacy.id).await == (LEGACY_FORMAT.to_owned(), historical.to_owned())
        );
        assert!(create(&pool, "denied-plaintext", first, None)
            .await
            .is_err());
        assert!(replace_secret(&pool, &legacy.id, Some(first), None)
            .await
            .is_err());
        rejected_sql(&pool,"UPDATE oauth_providers SET client_secret_value='new-plaintext' WHERE id='legacy-provider'","23514").await;
        rejected_sql(&pool,"UPDATE oauth_providers SET client_secret_format='plaintext-v0',client_secret_value='downgraded' WHERE name='encrypted-provider'","23514").await;
        rejected_sql(
            &pool,
            "UPDATE oauth_providers SET id='changed-id' WHERE name='encrypted-provider'",
            "23514",
        )
        .await;
        rejected_sql(&pool,"UPDATE oauth_providers SET client_secret_format='unknown' WHERE name='encrypted-provider'","23514").await;
        println!("PASS metadata-only preservation, explicit replacement, immutable ID and database downgrade guards");

        // Privileged synthetic damage: the explicit encrypted marker is kept.
        // Authentication failure must never cause legacy fallback.
        sqlx::query("UPDATE oauth_providers SET client_secret_value='synthetic-not-an-envelope' WHERE id=$1")
            .bind(&replaced.id).execute(&pool).await.unwrap();
        assert!(
            get_oauth_provider_exchange_secret(&pool, &replaced, Some(&keyring))
                .await
                .is_err()
        );
        assert!(delete_oauth_provider(&pool, &replaced.id).await.unwrap());
        assert!(required(&pool).await);
        rejected_sql(
            &pool,
            "UPDATE oauth_provider_credential_policy SET encryption_required=FALSE WHERE singleton",
            "23514",
        )
        .await;
        rejected_sql(
            &pool,
            "DELETE FROM oauth_provider_credential_policy",
            "23514",
        )
        .await;
        rejected_sql(&pool, "TRUNCATE oauth_provider_credential_policy", "23514").await;
        assert!(create(&pool, "still-denied", first, None).await.is_err());
        assert!(require_oauth_provider_keyring(&pool, None).await.is_err());
        let promoted = replace_secret(&pool, &legacy.id, Some(second), Some(&keyring))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored(&pool, &promoted.id).await.0, ENCRYPTED_FORMAT);
        assert!(get_oauth_account_with_provider(&pool, "storage-account")
            .await
            .unwrap()
            .is_some());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &promoted, Some(&keyring))
                .await
                .unwrap()
                .unwrap()
                .expose()
                == second
        );
        println!("PASS corrupt encrypted record fails closed; deleting last encrypted row does not deactivate policy; explicit replacement upgrades legacy row");

        // Test the normal startup adapter and authenticated HTTP management
        // endpoints, not just the DB helpers. The fixture is isolated by the
        // acceptance runner and uses no real provider endpoint or credential.
        let mut config = crate::config::Config {
            environment: "test".to_owned(),
            mail_provider: "disabled".to_owned(),
            redis_url: None,
            provider_credential_keyring: None,
            ..Default::default()
        };
        assert!(crate::startup::init_app_router_with_db_and_admin(
            config.clone(),
            url,
            "storage-admin",
            "synthetic-admin-secret"
        )
        .await
        .is_err());
        config.provider_credential_keyring = Some(std::sync::Arc::new(ring(7, "active")));
        let app = crate::startup::init_app_router_with_db_and_admin(
            config,
            url,
            "storage-admin",
            "synthetic-admin-secret",
        )
        .await
        .unwrap();
        let server = axum_test::TestServer::new(app);
        let response = server
            .post("/v1/admin/token")
            .json(&serde_json::json!({
                "client_id":"storage-admin","client_secret":"synthetic-admin-secret"
            }))
            .await;
        response.assert_status_ok();
        let auth: serde_json::Value = response.json();
        let bearer = format!("Bearer {}", auth["access_token"].as_str().unwrap());
        let response=server.post("/api/oauth/providers").add_header("Authorization",&bearer).json(&serde_json::json!({
            "name":"http-encrypted","client_id":"synthetic-client","client_secret":"synthetic-http-first",
            "authorization_url":"https://idp.example.test/auth","token_url":"https://idp.example.test/token",
            "user_info_url":"https://idp.example.test/user","scope":"profile","redirect_url":"https://keylo.example.test/callback"
        })).await;
        response.assert_status_ok();
        let body: serde_json::Value = response.json();
        assert_eq!(body["data"].as_object().unwrap().len(), 11);
        assert!(!body.to_string().contains("synthetic-http-first"));
        let id = body["data"]["id"].as_str().unwrap();
        let value = stored(&pool, id).await;
        assert_eq!(value.0, ENCRYPTED_FORMAT);
        assert!(
            keyring.decrypt(LegacyOAuth, id, &value.1).unwrap().expose() == "synthetic-http-first"
        );
        let response = server
            .put(&format!("/api/oauth/providers/{id}"))
            .add_header("Authorization", &bearer)
            .json(&serde_json::json!({
                "client_secret":"synthetic-http-replacement"
            }))
            .await;
        response.assert_status_ok();
        let updated: serde_json::Value = response.json();
        assert_eq!(updated["data"].as_object().unwrap().len(), 11);
        assert!(!updated.to_string().contains("synthetic-http-replacement"));
        let value = stored(&pool, id).await;
        assert_eq!(value.0, ENCRYPTED_FORMAT);
        assert!(
            keyring.decrypt(LegacyOAuth, id, &value.1).unwrap().expose()
                == "synthetic-http-replacement"
        );
        let response = server
            .get(&format!("/api/oauth/providers/{id}"))
            .add_header("Authorization", &bearer)
            .await;
        response.assert_status_ok();
        let detail: serde_json::Value = response.json();
        assert_eq!(detail["data"], updated["data"]);
        let response = server
            .get("/api/oauth/providers")
            .add_header("Authorization", &bearer)
            .await;
        response.assert_status_ok();
        let list: serde_json::Value = response.json();
        assert!(list["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v.as_object().unwrap().len() == 11));
        assert!(!list.to_string().contains("provider-secret:v1:"));
        drop(server);
        println!("PASS activated database startup rejects absent keyring; authenticated HTTP creation/replacement/list/detail persist encrypted credentials and preserve response shape");
        database.cleanup().await;
    }
}
