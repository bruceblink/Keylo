//! Migrations need global access to forced-RLS tables across SQLx transactions.

use super::{
    GLOBAL_SCOPE_VALUE, SCOPE_CONTEXT_SETTING, TENANT_CONTEXT_SETTING, USER_CONTEXT_SETTING,
};
use anyhow::Result;
use sqlx::{Connection, PgPool};

/// Detach the migration connection before setting session scope. It is closed
/// even on failure, so no runtime pool connection can inherit global access.
pub(super) async fn run(pool: &PgPool) -> Result<()> {
    let mut connection = pool.acquire().await?.detach();
    let result = migrate(&mut connection).await;
    let close_result = connection.close().await;
    result?;
    close_result?;
    Ok(())
}

async fn migrate(connection: &mut sqlx::PgConnection) -> Result<()> {
    for (setting, value) in [
        (SCOPE_CONTEXT_SETTING, GLOBAL_SCOPE_VALUE),
        (TENANT_CONTEXT_SETTING, ""),
        (USER_CONTEXT_SETTING, ""),
    ] {
        sqlx::query("SELECT set_config($1, $2, false)")
            .bind(setting)
            .bind(value)
            .execute(&mut *connection)
            .await?;
    }
    sqlx::migrate!("./migrations")
        .run_direct(None, connection, false)
        .await?;
    Ok(())
}
