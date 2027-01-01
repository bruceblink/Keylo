//! 在历史 PostgreSQL 结构上验证旧会话与令牌的退役条件。

#[path = "support/rollback_rehearsal.rs"]
mod support;

use anyhow::{ensure, Context, Result};
use keylo::db::{self, CreateRefreshSessionParams};
use sha2::{Digest, Sha256};
use sqlx::{migrate::Migrator, PgPool};
use std::time::{SystemTime, UNIX_EPOCH};

const P1: &str = include_str!("../migrations/20270101060000_drop_legacy_sessions.sql");
const P2: &str = include_str!("../migrations/20270101070000_drop_legacy_refresh_tokens.sql");

fn hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

async fn migrate_before_retirement(pool: &PgPool) -> Result<()> {
    let full = sqlx::migrate!("./migrations");
    let prior = Migrator::with_migrations(
        full.iter()
            .filter(|migration| migration.version < 20270101060000)
            .cloned()
            .collect(),
    );
    prior.run(pool).await?;
    // 在旧表仍存在的结构上验证历史回填、约束、索引和触发器重放。
    let scope_migration =
        include_str!("../migrations/20261222120000_add_tenant_scope_to_sessions_and_audit.sql");
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::raw_sql(scope_migration).execute(&mut *tx).await?;
    sqlx::raw_sql(scope_migration).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn rejected(pool: &PgPool, migration: &'static str, reason: &str) -> Result<()> {
    let error = sqlx::raw_sql(migration)
        .execute(pool)
        .await
        .expect_err("unsafe retirement accepted");
    ensure!(
        error.to_string().contains(reason),
        "unexpected retirement error"
    );
    Ok(())
}

async fn legacy_token(pool: &PgPool, id: &str, token: &str, revoked: bool) -> Result<()> {
    sqlx::query(
        "INSERT INTO refresh_tokens (id, client_id, token_hash, expires_at, revoked)
        VALUES ($1, 'retirement-client', $2, NOW() + INTERVAL '1 hour', $3)",
    )
    .bind(id)
    .bind(hash(token))
    .bind(revoked)
    .execute(pool)
    .await?;
    Ok(())
}

async fn new_session(pool: &PgPool, principal: &str, id: &str, token: &str) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    db::create_refresh_session(
        pool,
        CreateRefreshSessionParams {
            session_id: id,
            principal_id: principal,
            client_id: "retirement-client",
            organization_id: None,
            refresh_token_id: id,
            refresh_token: token,
            access_jti: id,
            login_ip: None,
            user_agent: None,
            expires_at: now + 3600,
        },
    )
    .await?;
    Ok(())
}

async fn verify_retirement(pool: &PgPool) -> Result<()> {
    migrate_before_retirement(pool).await?;
    // 使用无自动角色的内部账号。当前客户账号函数只写入 P3 后的主体角色表，
    // 无法构造 P3 前一致的历史数据。
    let user = db::create_user_with_email_verified_as_class(
        pool,
        "retirement-user",
        "retirement@example.test",
        None,
        false,
        "internal_employee",
    )
    .await?;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at)
        VALUES ('old-session', $1, $2, NOW() + INTERVAL '1 hour')",
    )
    .bind(&user.id)
    .bind(hash("old-session-token"))
    .execute(pool)
    .await?;
    rejected(pool, P1, "unexpired legacy sessions").await?;
    sqlx::query(
        "UPDATE sessions SET expires_at = NOW() - INTERVAL '1 second' WHERE id = 'old-session'",
    )
    .execute(pool)
    .await?;
    sqlx::raw_sql(P1).execute(pool).await?;
    sqlx::raw_sql(P1).execute(pool).await?;

    db::create_client(
        pool,
        "retirement-client",
        "synthetic-test-secret",
        "Retirement test",
        None,
    )
    .await?;
    let principal = db::ensure_client_principal(pool, "retirement-client")
        .await?
        .context("missing client principal")?;
    legacy_token(pool, "legacy-only", "legacy-only-token", false).await?;
    rejected(pool, P2, "unmatched active legacy refresh tokens").await?;
    sqlx::query("UPDATE refresh_tokens SET expires_at = NOW() - INTERVAL '1 second' WHERE id = 'legacy-only'")
        .execute(pool).await?;
    new_session(pool, &principal.id, "dual-active", "dual-active-token").await?;
    legacy_token(pool, "dual-active", "dual-active-token", false).await?;
    new_session(pool, &principal.id, "dual-revoked", "dual-revoked-token").await?;
    legacy_token(pool, "dual-revoked", "dual-revoked-token", true).await?;
    let rotation = db::consume_and_rotate_refresh_session(
        pool,
        "dual-revoked-token",
        None,
        "rotated-revoked",
        "rotated-revoked-token",
        "access",
    )
    .await?;
    ensure!(
        matches!(rotation, db::ConsumeRefreshSessionResult::Consumed(_)),
        "rotation failed"
    );
    rejected(pool, P2, "revoked legacy refresh tokens still active").await?;
    ensure!(
        db::revoke_refresh_session(pool, "dual-revoked", Some("test_revoked")).await?,
        "revoke failed"
    );
    sqlx::raw_sql(P2).execute(pool).await?;
    sqlx::raw_sql(P2).execute(pool).await?;
    let active: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL FROM refresh_sessions WHERE id = 'dual-active'",
    )
    .fetch_one(pool)
    .await?;
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM refresh_sessions WHERE id = 'dual-revoked'",
    )
    .fetch_one(pool)
    .await?;
    ensure!(
        active && revoked,
        "retirement changed current session status"
    );
    db::run_migrations(pool).await?;
    db::run_migrations(pool).await?;
    let tables_absent: bool = sqlx::query_scalar("SELECT to_regclass('public.sessions') IS NULL AND to_regclass('public.refresh_tokens') IS NULL")
        .fetch_one(pool).await?;
    ensure!(tables_absent, "legacy tables remain");
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database in TEST_DATABASE_URL"]
async fn legacy_retirement_preserves_live_sessions_and_revocations() -> Result<()> {
    let (maintenance, name, _, pool) = support::fresh_database().await?;
    let result = verify_retirement(&pool).await;
    pool.close().await;
    support::drop_database(&maintenance, &name).await?;
    result
}
