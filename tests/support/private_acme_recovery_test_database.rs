use anyhow::Result;
use sqlx::PgPool;

pub(crate) async fn install_recovery_commit_failure(pool: &PgPool) -> Result<()> {
    install_failure(pool, "completed").await
}

pub(crate) async fn install_unknown_commit_failure(pool: &PgPool) -> Result<()> {
    install_failure(pool, "outcome_unknown").await
}

async fn install_failure(pool: &PgPool, status: &'static str) -> Result<()> {
    let sql = format!(
        "CREATE OR REPLACE FUNCTION private_acme_test_fail_recovery()
         RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF NEW.status = TG_ARGV[0] THEN
                 RAISE EXCEPTION 'test signer state commit failure';
             END IF;
             RETURN NEW;
         END;
         $$;
         CREATE CONSTRAINT TRIGGER private_acme_test_fail_recovery
             AFTER UPDATE ON private_acme_signer_calls
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             EXECUTE FUNCTION private_acme_test_fail_recovery('{status}');"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await?;
    Ok(())
}

pub(crate) async fn remove_recovery_commit_failure(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(
        "DROP TRIGGER IF EXISTS private_acme_test_fail_recovery ON private_acme_signer_calls;
         DROP FUNCTION IF EXISTS private_acme_test_fail_recovery();",
    )
    .execute(pool)
    .await?;
    Ok(())
}
