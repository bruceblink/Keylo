//! Check the signer claim's lock order against the issuance transaction.

use std::time::Duration;

use anyhow::{ensure, Result};
use chrono::Utc;
use keylo::{
    db::{
        self,
        private_ca_renewal_signer_call::{claim_renewal_signer_call, RenewalSignerCallClaim},
    },
    private_ca_renewal_issuer::RenewalIssuerPolicy,
};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::time::{sleep, timeout, Instant};

use super::{runtime_fixture, support};

async fn wait_for_holder(pool: &PgPool, holder_pid: i32) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM pg_stat_activity
               WHERE application_name = 'renewal-claim-lock-order'
                 AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid))
             )",
        )
        .bind(holder_pid)
        .fetch_one(pool)
        .await?;
        if blocked {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "claim did not wait on enrollment"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

async fn exercise(pool: &PgPool, claim_pool: &PgPool, policy: RenewalIssuerPolicy) -> Result<()> {
    let enrollment: String =
        sqlx::query_scalar("SELECT enrollment_id FROM certificate_orders WHERE id = $1")
            .bind(&policy.identity().order_id)
            .fetch_one(pool)
            .await?;
    let provider = policy.identity().issuer_provider_id.clone();
    let mut holder: Transaction<'_, Postgres> = pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *holder)
        .await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await?;
    sqlx::query("SELECT id FROM certificate_enrollments WHERE id = $1 FOR UPDATE")
        .bind(enrollment)
        .fetch_one(&mut *holder)
        .await?;

    let claim_pool = claim_pool.clone();
    let mut claim = tokio::spawn(async move {
        claim_renewal_signer_call(&claim_pool, policy.identity(), Utc::now().naive_utc()).await
    });
    let observed = wait_for_holder(pool, pid).await;
    if let Err(error) = observed {
        holder.rollback().await?;
        claim.abort();
        let _ = claim.await;
        return Err(error);
    }

    // Issuance locks the enrollment before the provider. The concurrent claim
    // must allow this transaction to acquire the provider while it waits.
    let provider_lock = sqlx::query("SELECT id FROM issuer_providers WHERE id = $1 FOR UPDATE")
        .bind(provider)
        .fetch_one(&mut *holder)
        .await;
    let lock_code = provider_lock.as_ref().err().and_then(|error| {
        error
            .as_database_error()
            .and_then(|database| database.code())
            .map(|code| code.into_owned())
    });
    if provider_lock.is_ok() {
        holder.commit().await?;
    } else {
        holder.rollback().await?;
    }
    let claim_result = match timeout(Duration::from_secs(10), &mut claim).await {
        Ok(joined) => joined?,
        Err(_) => {
            claim.abort();
            let _ = claim.await;
            anyhow::bail!("claim did not finish after releasing the holder");
        }
    };
    let claim_code = claim_result.as_ref().err().and_then(|error| {
        error
            .downcast_ref::<sqlx::Error>()
            .and_then(|error| error.as_database_error())
            .and_then(|database| database.code())
            .map(|code| code.into_owned())
    });
    println!("T7_RENEWAL_LOCK_ORDER provider_sqlstate={lock_code:?} claim_sqlstate={claim_code:?}");
    ensure!(
        provider_lock.is_ok(),
        "issuance could not lock provider: {lock_code:?}"
    );
    ensure!(
        matches!(claim_result, Ok(RenewalSignerCallClaim::Start)),
        "signer claim did not start: {claim_code:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated PostgreSQL 17 and OpenSSL"]
async fn signer_claim_respects_issuance_lock_order() -> Result<()> {
    let configured = url::Url::parse(&std::env::var("TEST_DATABASE_URL")?)?;
    ensure!(
        configured.scheme() == "postgres"
            && configured.host_str() == Some("127.0.0.1")
            && configured.port().is_some()
            && configured.username() == "keylo_renewal_batch"
            && configured.path() == "/keylo_renewal_batch"
            && configured.query().is_none()
            && configured.fragment().is_none(),
        "lock-order acceptance requires the isolated loopback test database"
    );
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let csr = runtime_fixture::generate_csr()?;
        let fixture = runtime_fixture::seed_fixture(&pool, &csr, &"0".repeat(64)).await?;
        let mut url = url::Url::parse(&maintenance)?;
        url.set_path(&format!("/{database}"));
        url.query_pairs_mut()
            .append_pair("application_name", "renewal-claim-lock-order");
        let claim_pool = db::init_db_pool(url.as_str()).await?;
        let result = exercise(&pool, &claim_pool, fixture.policy).await;
        claim_pool.close().await;
        result
    }
    .await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}
