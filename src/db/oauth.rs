use anyhow::Result;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::models::*;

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
) -> Result<OAuthProvider> {
    validate_https_url("authorization_url", authorization_url)?;
    validate_https_url("token_url", token_url)?;
    validate_https_url("user_info_url", user_info_url)?;

    let id = Uuid::new_v4().to_string();
    let now = chrono::Local::now().naive_utc();

    let provider = sqlx::query_as::<_, OAuthProvider>(
        r#"
        INSERT INTO oauth_providers (
            id, name, client_id, client_secret, authorization_url,
            token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        RETURNING id, name, client_id, authorization_url,
                  token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(client_id)
    .bind(client_secret)
    .bind(authorization_url)
    .bind(token_url)
    .bind(user_info_url)
    .bind(scope)
    .bind(redirect_url)
    .bind(true)
    .bind(now)
    .bind(now)
    .fetch_one(pool)
    .await?;

    Ok(provider)
}

/// 获取所有OAuth提供商
pub async fn get_all_oauth_providers(pool: &PgPool) -> Result<Vec<OAuthProvider>> {
    let providers = sqlx::query_as::<_, OAuthProvider>(
        "SELECT id, name, client_id, authorization_url,
                token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
         FROM oauth_providers WHERE active = TRUE ORDER BY name",
    )
    .fetch_all(pool)
    .await?;

    Ok(providers)
}

/// 根据ID获取OAuth提供商
pub async fn get_oauth_provider_by_id(
    pool: &PgPool,
    provider_id: &str,
) -> Result<Option<OAuthProvider>> {
    let provider = sqlx::query_as::<_, OAuthProvider>(
        "SELECT id, name, client_id, authorization_url,
                token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
         FROM oauth_providers WHERE id = $1 AND active = TRUE",
    )
    .bind(provider_id)
    .fetch_optional(pool)
    .await?;

    Ok(provider)
}

/// 根据名称获取OAuth提供商
pub async fn get_oauth_provider_by_name(
    pool: &PgPool,
    name: &str,
) -> Result<Option<OAuthProvider>> {
    let provider = sqlx::query_as::<_, OAuthProvider>(
        "SELECT id, name, client_id, authorization_url,
                token_url, user_info_url, scope, redirect_url, active, created_at, updated_at
         FROM oauth_providers WHERE name = $1 AND active = TRUE",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?;

    Ok(provider)
}

/// Load the credential only after the callback has validated its transaction
/// and outcome. Reject a disabled, removed or changed provider rather than
/// pairing older metadata with a newer credential.
pub(crate) async fn get_oauth_provider_exchange_secret(
    pool: &PgPool,
    provider: &OAuthProvider,
) -> Result<Option<OAuthProviderSecret>> {
    if !provider.active {
        return Ok(None);
    }
    let secret = sqlx::query_scalar::<_, String>(
        "SELECT client_secret FROM oauth_providers
         WHERE id = $1 AND updated_at = $2 AND active = TRUE",
    )
    .bind(&provider.id)
    .bind(provider.updated_at)
    .fetch_optional(pool)
    .await?;
    Ok(secret.map(OAuthProviderSecret::new))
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

    let provider = sqlx::query_as::<_, OAuthProvider>(
        r#"
        UPDATE oauth_providers
        SET name = COALESCE($2, name),
            client_id = COALESCE($3, client_id),
            client_secret = COALESCE($4, client_secret),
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
    .bind(client_secret)
    .bind(authorization_url)
    .bind(token_url)
    .bind(user_info_url)
    .bind(scope)
    .bind(redirect_url)
    .bind(active)
    .bind(now)
    .fetch_optional(pool)
    .await?;

    Ok(provider)
}

/// 删除OAuth提供商
pub async fn delete_oauth_provider(pool: &PgPool, provider_id: &str) -> Result<bool> {
    let result = sqlx::query("DELETE FROM oauth_providers WHERE id = $1")
        .bind(provider_id)
        .execute(pool)
        .await?;

    Ok(result.rows_affected() > 0)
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
    .fetch_one(pool)
    .await?;

    Ok(account)
}

/// Record a login without reading or changing previously retained credentials.
pub async fn record_oauth_account_login(
    pool: &PgPool,
    account_id: &str,
) -> Result<Option<UserOAuthAccount>> {
    let now = chrono::Local::now().naive_utc();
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
    .fetch_optional(pool)
    .await?;

    Ok(account)
}

/// 根据提供商用户ID查找OAuth账户
pub async fn find_oauth_account_by_provider_user_id(
    pool: &PgPool,
    provider_id: &str,
    provider_user_id: &str,
) -> Result<Option<UserOAuthAccount>> {
    let account = sqlx::query_as::<_, UserOAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, provider_username,
                provider_email, token_expires_at,
                linked_at, last_login_at
         FROM user_oauth_accounts
         WHERE provider_id = $1 AND provider_user_id = $2",
    )
    .bind(provider_id)
    .bind(provider_user_id)
    .fetch_optional(pool)
    .await?;

    Ok(account)
}

/// 获取用户的所有OAuth账户
pub async fn get_user_oauth_accounts(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<UserOAuthAccount>> {
    let accounts = sqlx::query_as::<_, UserOAuthAccount>(
        "SELECT id, user_id, provider_id, provider_user_id, provider_username,
                provider_email, token_expires_at,
                linked_at, last_login_at
         FROM user_oauth_accounts
         WHERE user_id = $1
         ORDER BY linked_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    Ok(accounts)
}

/// 取消关联OAuth账户
pub async fn unlink_oauth_account(pool: &PgPool, user_id: &str, provider_id: &str) -> Result<bool> {
    let result =
        sqlx::query("DELETE FROM user_oauth_accounts WHERE user_id = $1 AND provider_id = $2")
            .bind(user_id)
            .bind(provider_id)
            .execute(pool)
            .await?;

    Ok(result.rows_affected() > 0)
}

/// 获取OAuth账户的提供商信息
pub async fn get_oauth_account_with_provider(
    pool: &PgPool,
    account_id: &str,
) -> Result<Option<(UserOAuthAccount, OAuthProvider)>> {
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
    .fetch_optional(pool)
    .await?;

    match result {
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

            Ok(Some((account, provider)))
        }
        None => Ok(None),
    }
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
            get_oauth_provider_exchange_secret(&pool, &provider)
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
        )
        .await
        .unwrap()
        .unwrap();
        assert_metadata(&renamed);
        assert!(renamed.updated_at > provider.updated_at);
        assert!(get_oauth_provider_exchange_secret(&pool, &provider)
            .await
            .unwrap()
            .is_none());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &renamed)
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
        )
        .await
        .unwrap()
        .unwrap();
        assert_metadata(&rotated);
        assert!(get_oauth_provider_exchange_secret(&pool, &renamed)
            .await
            .unwrap()
            .is_none());
        assert!(
            get_oauth_provider_exchange_secret(&pool, &rotated)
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
        )
        .await
        .unwrap()
        .unwrap();
        assert_metadata(&disabled);
        assert!(get_oauth_provider_by_name(&pool, &name)
            .await
            .unwrap()
            .is_none());
        assert!(get_oauth_provider_exchange_secret(&pool, &rotated)
            .await
            .unwrap()
            .is_none());
        assert!(get_oauth_provider_exchange_secret(&pool, &disabled)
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
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            get_oauth_provider_exchange_secret(&pool, &enabled)
                .await
                .unwrap()
                .unwrap()
                .expose()
                == next
        );
        assert!(get_oauth_provider_exchange_secret(&pool, &rotated)
            .await
            .unwrap()
            .is_none());
        assert!(delete_oauth_provider(&pool, &id).await.unwrap());
        assert!(get_oauth_provider_exchange_secret(&pool, &enabled)
            .await
            .unwrap()
            .is_none());
        pool.close().await;
    }
}
