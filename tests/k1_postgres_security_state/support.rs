use anyhow::{ensure, Context, Result};
use keylo::db::{
    self, CleanupDecision, LoginFailureDecision, LoginLockDecision, PostgresSecurityStateStore,
};
use sqlx::PgPool;

#[path = "../support/test_database.rs"]
pub(super) mod test_database;

struct IsolatedDatabase {
    maintenance_url: String,
    prefix: String,
    name: String,
    pool: PgPool,
}

impl IsolatedDatabase {
    async fn new(prefix: &str) -> Result<Self> {
        let (maintenance_url, name, _database_url, pool) =
            test_database::fresh_database(prefix).await?;
        if let Err(error) = db::run_migrations(&pool).await {
            pool.close().await;
            let _ = test_database::drop_database(&maintenance_url, prefix, &name).await;
            return Err(error).context("run migrations for isolated K1.2 cleanup test");
        }
        Ok(Self {
            maintenance_url,
            prefix: prefix.to_owned(),
            name,
            pool,
        })
    }

    fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn close(self) -> Result<()> {
        self.pool.close().await;
        test_database::drop_database(&self.maintenance_url, &self.prefix, &self.name)
            .await
            .context("drop isolated K1.2 cleanup test database")
    }
}

pub(crate) async fn cleanup01_postgres_removes_only_expired_security_state() -> Result<()> {
    let database = IsolatedDatabase::new("keylo_k12_cleanup01").await?;
    let test_result = cleanup01_check(database.pool()).await;
    let cleanup_result = database.close().await;
    test_result?;
    cleanup_result?;
    Ok(())
}

async fn cleanup01_check(pool: &PgPool) -> Result<()> {
    let store = PostgresSecurityStateStore::new(pool);
    let digest = [0xAA_u8; 32];
    sqlx::query(
        r#"INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, "count", expires_at, created_at, updated_at)
         VALUES (
             'source', $1, CURRENT_TIMESTAMP - INTERVAL '10 seconds', 1,
             CURRENT_TIMESTAMP - INTERVAL '1 second',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds'
         )"#,
    )
    .bind(digest)
    .execute(pool)
    .await
    .context("insert expired rate bucket")?;
    sqlx::query(
        "INSERT INTO public.security_login_states
             (key_digest, failed_count, failure_expires_at, created_at, updated_at)
         VALUES (
             $1, 1, CURRENT_TIMESTAMP - INTERVAL '1 second',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds',
             CURRENT_TIMESTAMP - INTERVAL '20 seconds'
         )",
    )
    .bind(digest)
    .execute(pool)
    .await
    .context("insert expired login state")?;

    let decision = store.cleanup_expired(10).await;
    ensure!(
        decision == CleanupDecision::Removed { rows: 2 },
        "cleanup removed an unexpected number of rows: {decision:?}"
    );
    let rate_rows = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM public.security_rate_buckets WHERE key_digest = $1",
    )
    .bind(digest)
    .fetch_one(pool)
    .await
    .context("count rate buckets")?;
    ensure!(rate_rows == 0, "expired rate bucket remains");
    let login_rows = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(digest)
    .fetch_one(pool)
    .await
    .context("count login states")?;
    ensure!(login_rows == 0, "expired login state remains");
    Ok(())
}

pub(crate) async fn cleanup02_postgres_skips_in_flight_writes_and_preserves_renewed_state(
) -> Result<()> {
    let database = IsolatedDatabase::new("keylo_k12_cleanup02").await?;
    let test_result = cleanup02_check(database.pool()).await;
    let cleanup_result = database.close().await;
    test_result?;
    cleanup_result?;
    Ok(())
}

async fn cleanup02_check(pool: &PgPool) -> Result<()> {
    let store = PostgresSecurityStateStore::new(pool);
    let busy = [0xAB; 32];
    let idle = [0xAC; 32];
    let live = [0xAD; 32];
    seed_cleanup02(pool, &store, &busy, &idle, &live).await?;

    // Hold row locks in an independent DB transaction. The old row versions
    // still look expired to other transactions until this write commits.
    let mut writer = pool.begin().await.context("begin concurrent writer")?;
    sqlx::query(r#"UPDATE public.security_rate_buckets SET "count" = 2 WHERE key_digest = $1"#)
        .bind(busy)
        .execute(&mut *writer)
        .await
        .context("lock expired rate bucket")?;
    sqlx::query(
        "UPDATE public.security_login_states
         SET failed_count = 1, failure_expires_at = CURRENT_TIMESTAMP + INTERVAL '1 hour'
         WHERE key_digest = $1",
    )
    .bind(busy)
    .execute(&mut *writer)
    .await
    .context("renew login failures while holding row lock")?;

    let first_batch =
        tokio::time::timeout(std::time::Duration::from_secs(5), store.cleanup_expired(1))
            .await
            .context("cleanup waited for an in-flight writer")?;
    ensure!(
        first_batch == CleanupDecision::Removed { rows: 2 },
        "first cleanup batch removed an unexpected number of rows: {first_batch:?}"
    );
    writer.commit().await.context("commit concurrent writer")?;

    // The previously locked expired bucket can be reclaimed in a later batch.
    // The renewed failure window and the active lock must remain.
    let second_batch = store.cleanup_expired(1).await;
    ensure!(
        second_batch == CleanupDecision::Removed { rows: 1 },
        "second cleanup batch removed an unexpected number of rows: {second_batch:?}"
    );
    let renewed: (i64, bool) = sqlx::query_as(
        "SELECT failed_count, failure_expires_at > CURRENT_TIMESTAMP
         FROM public.security_login_states WHERE key_digest = $1",
    )
    .bind(busy)
    .fetch_one(pool)
    .await
    .context("read renewed failure state")?;
    ensure!(
        renewed == (1, true),
        "renewed login state was not preserved"
    );
    let lock_state = store.check_login_lock(&live).await;
    ensure!(
        lock_state == LoginLockDecision::Locked,
        "active login lock was not preserved: {lock_state:?}"
    );
    let live_count: i64 = sqlx::query_scalar(
        r#"SELECT "count" FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(live)
    .fetch_one(pool)
    .await
    .context("read live rate bucket")?;
    ensure!(live_count == 1, "active rate bucket was changed");
    Ok(())
}

async fn seed_cleanup02(
    pool: &PgPool,
    store: &PostgresSecurityStateStore<'_>,
    busy: &[u8; 32],
    idle: &[u8; 32],
    live: &[u8; 32],
) -> Result<()> {
    // The busy row is strictly older, so the legacy LIMIT always picks it.
    for (digest, minutes) in [(busy, 10_i64), (idle, 5_i64)] {
        sqlx::query(
            r#"INSERT INTO public.security_rate_buckets
                (scope, key_digest, bucket_start, "count", expires_at)
               VALUES ('source', $1, CURRENT_TIMESTAMP - ($2::bigint + 10) * INTERVAL '1 minute',
                       1, CURRENT_TIMESTAMP - $2::bigint * INTERVAL '1 minute')"#,
        )
        .bind(digest)
        .bind(minutes)
        .execute(pool)
        .await
        .context("seed expired rate bucket")?;
        sqlx::query(
            "INSERT INTO public.security_login_states
                (key_digest, failed_count, failure_expires_at, created_at)
             VALUES ($1, 1, CURRENT_TIMESTAMP - $2::bigint * INTERVAL '1 minute',
                     CURRENT_TIMESTAMP - ($2::bigint + 10) * INTERVAL '1 minute')",
        )
        .bind(digest)
        .bind(minutes)
        .execute(pool)
        .await
        .context("seed expired login state")?;
    }
    sqlx::query(
        r#"INSERT INTO public.security_rate_buckets
            (scope, key_digest, bucket_start, "count", expires_at)
           VALUES ('source', $1, CURRENT_TIMESTAMP, 1,
                   CURRENT_TIMESTAMP + INTERVAL '1 hour')"#,
    )
    .bind(live)
    .execute(pool)
    .await
    .context("seed live rate bucket")?;
    let login_decision = store.record_login_failure(live, 1, 3600).await;
    ensure!(
        login_decision == LoginFailureDecision::Locked,
        "active login state setup failed: {login_decision:?}"
    );
    Ok(())
}
