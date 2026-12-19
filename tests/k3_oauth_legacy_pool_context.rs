//! K3 OAuth legacy-pool scope acceptance.
//!
//! The legacy OAuth provider and linked-account tables are platform-owned and
//! do not carry `tenant_id`. Every production helper must therefore select
//! explicit Global scope before using a pooled connection. The temporary
//! PostgreSQL triggers below make an omitted scope fail closed.

use keylo::db::{
    create_oauth_provider, create_user, delete_oauth_provider,
    find_oauth_account_by_provider_user_id, get_all_oauth_providers,
    get_oauth_account_with_provider, get_oauth_provider_by_id, get_oauth_provider_by_name,
    get_user_oauth_accounts, init_db_pool, link_oauth_account, record_oauth_account_login,
    run_migrations, unlink_oauth_account, update_oauth_provider,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn install_global_oauth_triggers(pool: &PgPool) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_oauth_global_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
                RAISE EXCEPTION 'k3_oauth_global_scope_required';
            END IF;
            IF TG_OP = 'DELETE' THEN
                RETURN OLD;
            END IF;
            RETURN NEW;
        END;
        $function$;
        DROP TRIGGER IF EXISTS k3_oauth_provider_global_scope ON oauth_providers;
        DROP TRIGGER IF EXISTS k3_oauth_account_global_scope ON user_oauth_accounts;
        CREATE TRIGGER k3_oauth_provider_global_scope
        BEFORE INSERT OR UPDATE OR DELETE ON oauth_providers
        FOR EACH ROW EXECUTE FUNCTION k3_require_oauth_global_scope();
        CREATE TRIGGER k3_oauth_account_global_scope
        BEFORE INSERT OR UPDATE OR DELETE ON user_oauth_accounts
        FOR EACH ROW EXECUTE FUNCTION k3_require_oauth_global_scope();
        "#,
    ))
    .execute(pool)
    .await
    .expect("install OAuth Global scope triggers");
}

async fn remove_global_oauth_triggers(pool: &PgPool) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        DROP TRIGGER IF EXISTS k3_oauth_provider_global_scope ON oauth_providers;
        DROP TRIGGER IF EXISTS k3_oauth_account_global_scope ON user_oauth_accounts;
        DROP FUNCTION IF EXISTS k3_require_oauth_global_scope();
        "#,
    ))
    .execute(pool)
    .await
    .expect("remove OAuth Global scope triggers");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn oauth_legacy_pool_helpers_select_explicit_global_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("k3-oauth-user-{suffix}");
    let user = create_user(&pool, &username, &format!("{username}@example.test"), None)
        .await
        .expect("create OAuth account user");
    install_global_oauth_triggers(&pool).await;

    let provider_name = format!("k3-oauth-provider-{suffix}");
    let provider = create_oauth_provider(
        &pool,
        &provider_name,
        "k3-oauth-client",
        "k3-oauth-secret",
        "https://idp.example.test/authorize",
        "https://idp.example.test/token",
        "https://idp.example.test/userinfo",
        "openid profile",
        "https://keylo.example.test/callback",
        None,
    )
    .await
    .expect("create OAuth provider in Global scope");
    assert_eq!(
        get_oauth_provider_by_name(&pool, &provider_name)
            .await
            .expect("read OAuth provider by name")
            .as_ref()
            .map(|value| value.id.as_str()),
        Some(provider.id.as_str())
    );
    assert_eq!(
        get_oauth_provider_by_id(&pool, &provider.id)
            .await
            .expect("read OAuth provider by id")
            .expect("provider must exist")
            .id,
        provider.id
    );
    assert!(get_all_oauth_providers(&pool)
        .await
        .expect("list OAuth providers")
        .iter()
        .any(|value| value.id == provider.id));

    let updated = update_oauth_provider(
        &pool,
        &provider.id,
        Some("k3-oauth-provider-updated"),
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
    .expect("update OAuth provider in Global scope")
    .expect("updated provider must exist");
    assert_eq!(updated.name, "k3-oauth-provider-updated");

    let account = link_oauth_account(
        &pool,
        &user.id,
        &provider.id,
        "k3-upstream-subject",
        Some("k3-user"),
        Some("k3-user@example.test"),
    )
    .await
    .expect("link OAuth account in Global scope");
    let found = find_oauth_account_by_provider_user_id(&pool, &provider.id, "k3-upstream-subject")
        .await
        .expect("find OAuth account")
        .expect("OAuth account must exist");
    assert_eq!(found.id, account.id);
    let accounts = get_user_oauth_accounts(&pool, &user.id)
        .await
        .expect("list user OAuth accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].id, account.id);
    let projected = get_oauth_account_with_provider(&pool, &account.id)
        .await
        .expect("read OAuth account with provider")
        .expect("account projection must exist");
    assert_eq!(projected.0.id, account.id);
    assert_eq!(projected.1.id, provider.id);
    record_oauth_account_login(&pool, &account.id)
        .await
        .expect("record OAuth account login")
        .expect("account login update must exist");
    assert!(unlink_oauth_account(&pool, &user.id, &provider.id)
        .await
        .expect("unlink OAuth account in Global scope"));
    assert!(delete_oauth_provider(&pool, &provider.id)
        .await
        .expect("delete OAuth provider in Global scope"));

    let unscoped = sqlx::query(
        "INSERT INTO oauth_providers
         (id, name, client_id, client_secret_value, authorization_url,
          token_url, user_info_url, scope, redirect_url, active, created_at,
          updated_at, client_secret_format)
         VALUES ($1, $2, 'raw-client', 'raw-secret',
                 'https://idp.example.test/authorize',
                 'https://idp.example.test/token',
                 'https://idp.example.test/userinfo', 'openid',
                 'https://keylo.example.test/callback', TRUE, NOW(), NOW(),
                 'plaintext-v0')",
    )
    .bind(format!("raw-oauth-{suffix}"))
    .bind(format!("raw-oauth-{suffix}"))
    .execute(&pool)
    .await
    .expect_err("unscoped OAuth provider write must fail closed");
    assert!(unscoped
        .to_string()
        .contains("k3_oauth_global_scope_required"));

    let mut connection = pool.acquire().await.expect("acquire clean pool connection");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *connection)
            .await
            .expect("read pool scope after OAuth operations");
    assert_eq!(
        scope, None,
        "SET LOCAL scope must not leak through the pool"
    );
    drop(connection);

    remove_global_oauth_triggers(&pool).await;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean OAuth account user");
    pool.close().await;
}
