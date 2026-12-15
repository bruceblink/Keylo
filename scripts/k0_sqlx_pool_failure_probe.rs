// Isolated K0 example, not linked into the Keylo server.
// Run only on a synthetic, loopback PostgreSQL fixture.
use serde_json::json;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{
    future::{Future, poll_fn},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};

const ACQUIRE_TIMEOUT_MS: u64 = 500;
const CANCEL_HOLD_MS: u64 = 50;
const TRIALS: usize = 5;

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

async fn assert_reusable(pool: &PgPool) {
    let value: i32 = timeout(
        Duration::from_secs(3),
        sqlx::query_scalar::<_, i32>("select 1::integer").fetch_one(pool),
    )
    .await
    .expect("post-probe reuse timed out")
    .expect("post-probe query failed");
    assert_eq!(value, 1, "post-probe query mismatch");
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let port: u16 = std::env::var("KEYLO_K0_PG_PORT")
        .expect("fixture port")
        .parse()
        .expect("port");
    let database = std::env::var("KEYLO_K0_PG_DATABASE").expect("fixture database");
    assert!(
        database.starts_with("keylo_k0_pool_"),
        "fixture database identity"
    );
    let password = std::env::var("KEYLO_K0_PG_PASSWORD").expect("fixture password");
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username("postgres")
        .password(&password)
        .database(&database)
        .application_name("keylo-k0-pool-failure");
    let mut trials = Vec::with_capacity(TRIALS);
    for trial in 1..=TRIALS {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(ACQUIRE_TIMEOUT_MS))
            .connect_with(options.clone())
            .await
            .expect("fixture connect failed");
        assert_reusable(&pool).await;

        // Hold the sole connection; a second acquisition cannot succeed.
        let held = pool.acquire().await.expect("hold sole connection");
        assert_eq!(pool.size(), 1);
        assert_eq!(pool.num_idle(), 0);
        let begin = Instant::now();
        let failure = timeout(Duration::from_secs(5), pool.acquire())
            .await
            .expect("outer timeout instead of SQLx timeout");
        assert!(
            matches!(failure, Err(sqlx::Error::PoolTimedOut)),
            "expected PoolTimedOut"
        );
        let timeout_ms = elapsed_ms(begin);
        assert!(
            timeout_ms >= ACQUIRE_TIMEOUT_MS as f64,
            "timeout occurred early"
        );
        drop(held);
        assert_reusable(&pool).await;

        // Observe the first pending poll, not just task creation. Abort while the
        // single connection is still held, then prove the pool remains usable.
        let held = pool
            .acquire()
            .await
            .expect("hold sole connection for cancellation");
        assert_eq!(pool.num_idle(), 0);
        let contender_pool = pool.clone();
        let (pending_tx, pending_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let future = contender_pool.acquire();
            tokio::pin!(future);
            let mut pending_tx = Some(pending_tx);
            poll_fn(|cx| match future.as_mut().poll(cx) {
                Poll::Pending => {
                    if let Some(tx) = pending_tx.take() {
                        let _ = tx.send(Instant::now());
                    }
                    Poll::Pending
                }
                Poll::Ready(result) => Poll::Ready(result),
            })
            .await
        });
        let pending_at = timeout(Duration::from_secs(3), pending_rx)
            .await
            .expect("pending poll timeout")
            .expect("acquire completed before pending");
        sleep(Duration::from_millis(CANCEL_HOLD_MS)).await;
        task.abort();
        let cancelled = task
            .await
            .expect_err("acquisition completed instead of cancellation");
        assert!(
            cancelled.is_cancelled(),
            "task failed instead of cancellation"
        );
        let cancellation_ms = elapsed_ms(pending_at);
        assert!(
            cancellation_ms >= CANCEL_HOLD_MS as f64,
            "cancel occurred early"
        );
        drop(held);
        assert_reusable(&pool).await;

        pool.close().await;
        let begin = Instant::now();
        assert!(
            matches!(pool.acquire().await, Err(sqlx::Error::PoolClosed)),
            "closed pool result"
        );
        trials.push(json!({
            "trial": trial,
            "pool_exhaustion": {"outcome": "PoolTimedOut", "elapsed_ms": timeout_ms, "reusable": true},
            "pending_cancellation": {"outcome": "cancelled", "elapsed_from_pending_ms": cancellation_ms,
                                     "reusable": true},
            "closed_pool": {"outcome": "PoolClosed", "elapsed_ms": elapsed_ms(begin)}
        }));
    }
    println!(
        "{}",
        json!({"max_connections": 1, "acquire_timeout_ms": ACQUIRE_TIMEOUT_MS,
        "cancel_hold_ms": CANCEL_HOLD_MS, "trials": trials})
    );
}
