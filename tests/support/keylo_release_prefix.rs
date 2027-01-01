//! 在隔离库执行带原始校验和的 SQLx 历史迁移前缀。

use anyhow::{ensure, Result};
use sqlx::{migrate::Migrator, Connection, PgPool};

pub(crate) async fn migrate_prefix(pool: &PgPool, last: i64, expected: usize) -> Result<()> {
    let full = sqlx::migrate!("./migrations");
    let prefix =
        Migrator::with_migrations(full.iter().filter(|m| m.version <= last).cloned().collect());
    ensure!(
        prefix.iter().count() == expected,
        "unexpected historical migration count"
    );
    let mut connection = pool.acquire().await?.detach();
    let result = async {
        sqlx::query(
            "SELECT set_config('keylo.scope', 'global', false),
            set_config('keylo.tenant_id', '', false), set_config('keylo.user_id', '', false)",
        )
        .execute(&mut connection)
        .await?;
        prefix.run_direct(None, &mut connection, false).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let closed = connection.close().await;
    result?;
    closed?;
    Ok(())
}
