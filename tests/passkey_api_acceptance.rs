//! Enterprise Passkey storage and ceremony-state acceptance against PostgreSQL 17.
//!
//! WebAuthn cryptographic ceremony execution requires a real browser or
//! authenticator. This test covers the server-side state boundary: migration
//! replay, user scope, one-time challenge consumption, expiry, and revocation.

use anyhow::Context;
use keylo::{db, models::PASSKEY_CHALLENGE_TTL_SECONDS};
use sqlx::PgPool;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_enterprise_passkey_")
        .expect("only generated Enterprise Passkey databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn assert_generated_role_name(name: &str) {
    let suffix = name
        .strip_prefix("enterprise_passkey_runtime_")
        .expect("only generated Enterprise Passkey roles may be modified");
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

async fn drop_role(maintenance_url: &str, role_name: &str) -> anyhow::Result<()> {
    assert_generated_role_name(role_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS \"{role_name}\""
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
    let database_name = format!("keylo_enterprise_passkey_{}", Uuid::new_v4().simple());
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

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the Enterprise Rust acceptance step"]
async fn passkey_challenges_are_scoped_single_use_and_revocable() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let runtime_role = format!("enterprise_passkey_runtime_{}", Uuid::new_v4().simple());
    assert_generated_role_name(&runtime_role);
    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("Passkey migration replay must be idempotent")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261223160000_add_passkeys.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("Passkey migration body must be safe to replay")?;

        let user = db::create_user(
            &pool,
            &format!("enterprise-passkey-{}", Uuid::new_v4()),
            &format!("{}@example.test", Uuid::new_v4()),
            Some("K7PasskeyUser#123"),
        )
        .await?;
        let other_user = db::create_user(
            &pool,
            &format!("enterprise-passkey-other-{}", Uuid::new_v4()),
            &format!("{}@example.test", Uuid::new_v4()),
            Some("K7PasskeyOther#123"),
        )
        .await?;
        let challenge_state =
            serde_json::json!({"challenge":"server-only","origin":"https://id.example.test"});
        let expires_at = (chrono::Utc::now()
            + chrono::Duration::seconds(PASSKEY_CHALLENGE_TTL_SECONDS))
        .naive_utc();
        let challenge_id = db::create_passkey_challenge(
            &pool,
            &user.id,
            "registration",
            &challenge_state,
            expires_at,
        )
        .await?;
        assert_eq!(
            db::consume_passkey_challenge(&pool, &user.id, &challenge_id, "registration").await?,
            Some(challenge_state)
        );
        assert!(
            db::consume_passkey_challenge(&pool, &user.id, &challenge_id, "registration")
                .await?
                .is_none(),
            "a WebAuthn ceremony must be single-use"
        );

        let expired_id = db::create_passkey_challenge(
            &pool,
            &user.id,
            "authentication",
            &serde_json::json!({"challenge":"expired"}),
            expires_at,
        )
        .await?;
        sqlx::query(
            "UPDATE passkey_challenges
             SET created_at = NOW() - INTERVAL '10 seconds',
                 expires_at = NOW() - INTERVAL '1 second'
             WHERE id = $1",
        )
        .bind(&expired_id)
        .execute(&pool)
        .await?;
        assert!(
            db::consume_passkey_challenge(&pool, &user.id, &expired_id, "authentication")
                .await?
                .is_none(),
            "an expired ceremony must be rejected"
        );

        let other_challenge = db::create_passkey_challenge(
            &pool,
            &other_user.id,
            "registration",
            &serde_json::json!({"challenge":"other-user"}),
            expires_at,
        )
        .await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE \"{runtime_role}\" NOSUPERUSER NOBYPASSRLS NOLOGIN;
             GRANT USAGE ON SCHEMA public TO \"{runtime_role}\";
             GRANT SELECT, INSERT, UPDATE, DELETE ON passkey_credentials, passkey_challenges, mfa_recent_verifications TO \"{runtime_role}\";"
        )))
        .execute(&pool)
        .await?;

        let passkey_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO passkey_credentials
                (id, user_id, credential_id, credential, name)
             VALUES ($1, $2, $3, '{}'::jsonb, 'Recovery device')",
        )
        .bind(&passkey_id)
        .bind(&user.id)
        .bind(format!("credential-{}", Uuid::new_v4()))
        .execute(&pool)
        .await?;
        assert!(db::has_enabled_passkey(&pool, &user.id).await?);
        assert_eq!(db::list_passkeys(&pool, &user.id).await?.len(), 1);
        assert!(db::revoke_passkey(&pool, &user.id, &passkey_id).await?);
        assert!(!db::has_enabled_passkey(&pool, &user.id).await?);
        assert!(
            !db::revoke_passkey(&pool, &user.id, &passkey_id).await?,
            "revocation must be idempotent and report no second mutation"
        );

        let mut self_scope = pool.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET LOCAL ROLE \"{runtime_role}\""
        )))
        .execute(&mut *self_scope)
        .await?;
        db::set_user_scope(&mut self_scope, &user.id).await?;
        let challenge_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkey_challenges")
            .fetch_one(&mut *self_scope)
            .await?;
        assert_eq!(
            challenge_rows, 2,
            "SELF scope must expose only the current user"
        );
        let hidden_other_user: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM passkey_challenges WHERE user_id = $1",
        )
        .bind(&other_user.id)
        .fetch_one(&mut *self_scope)
        .await?;
        assert_eq!(hidden_other_user, 0);
        self_scope.rollback().await?;
        let _ = other_challenge;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    drop_role(&maintenance_url, &runtime_role).await?;
    result
}
