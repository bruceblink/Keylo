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
#[path = "oauth_provider_projection_tests.rs"]
mod provider_projection_tests;

#[cfg(test)]
#[path = "oauth_provider_storage_tests.rs"]
mod provider_storage_tests;
