// Isolated loopback-only SQLx connection-establishment and cancellation probe.
use serde_json::json;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::{
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::timeout,
};

const ACQUIRE_MS: u64 = 500;
const TRIALS: usize = 5;

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

fn pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(ACQUIRE_MS))
}

async fn assert_reusable(pool: &PgPool) {
    let value = timeout(
        Duration::from_secs(3),
        sqlx::query_scalar::<_, i32>("select 1::integer").fetch_one(pool),
    )
    .await
    .expect("reuse timed out")
    .expect("reuse failed");
    assert_eq!(value, 1);
}

async fn handshake_timeout(options: &PgConnectOptions, pg_port: u16) -> serde_json::Value {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind proxy");
    let proxy_port = listener.local_addr().expect("proxy address").port();
    let pool = pool_options().connect_lazy_with(options.clone().port(proxy_port));
    let contender = pool.clone();
    let begin = Instant::now();
    let task = tokio::spawn(async move { contender.acquire().await });
    let (mut stalled, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("no TCP connection")
        .expect("accept");
    let mut startup = [0_u8; 8];
    timeout(Duration::from_secs(3), stalled.read_exact(&mut startup))
        .await
        .expect("no startup bytes")
        .expect("read startup");
    assert_eq!(
        u32::from_be_bytes(startup[4..8].try_into().unwrap()),
        196608
    );
    // Keep the socket open and never answer the PostgreSQL startup packet.
    let result = timeout(Duration::from_secs(3), task)
        .await
        .expect("outer timeout")
        .expect("acquisition task failed");
    assert!(matches!(result, Err(sqlx::Error::PoolTimedOut)));
    let latency = elapsed_ms(begin);
    assert!(latency >= ACQUIRE_MS as f64);
    drop(stalled);

    // Same pool and endpoint, now forward to the real disposable PostgreSQL server.
    let proxy = tokio::spawn(async move {
        let (mut frontend, _) = listener.accept().await.expect("accept recovery");
        let mut backend = TcpStream::connect(("127.0.0.1", pg_port))
            .await
            .expect("connect real fixture");
        copy_bidirectional(&mut frontend, &mut backend)
            .await
            .expect("proxy IO");
    });
    assert_reusable(&pool).await;
    pool.close().await;
    timeout(Duration::from_secs(3), proxy)
        .await
        .expect("proxy close timeout")
        .expect("proxy task failed");
    json!({"outcome": "PoolTimedOut", "elapsed_ms": latency,
           "startup_packet_observed": true, "same_pool_reusable": true})
}

async fn cancel_after_connection(options: &PgConnectOptions) -> serde_json::Value {
    let connected = Arc::new(Notify::new());
    let sequence = Arc::new(AtomicUsize::new(0));
    let first_pid = Arc::new(AtomicI32::new(0));
    let pool = pool_options()
        .after_connect({
            let connected = Arc::clone(&connected);
            let sequence = Arc::clone(&sequence);
            let first_pid = Arc::clone(&first_pid);
            move |connection, _metadata| {
                let connected = Arc::clone(&connected);
                let sequence = Arc::clone(&sequence);
                let first_pid = Arc::clone(&first_pid);
                Box::pin(async move {
                    // This hook runs after the acquired permit is used to establish
                    // a physical connection and before the pool delivers it.
                    if sequence.fetch_add(1, Ordering::SeqCst) == 0 {
                        let pid = sqlx::query_scalar::<_, i32>("select pg_backend_pid()")
                            .fetch_one(&mut *connection)
                            .await?;
                        first_pid.store(pid, Ordering::SeqCst);
                        connected.notify_one();
                        pending::<()>().await;
                    }
                    Ok(())
                })
            }
        })
        .connect_lazy_with(options.clone());
    let contender = pool.clone();
    let task = tokio::spawn(async move { contender.acquire().await });
    timeout(Duration::from_secs(3), connected.notified())
        .await
        .expect("after_connect hook not reached");
    assert!(first_pid.load(Ordering::SeqCst) > 0);
    let begin = Instant::now();
    task.abort();
    assert!(
        task.await
            .expect_err("connection delivered before cancel")
            .is_cancelled()
    );
    let cancel_ms = elapsed_ms(begin);
    let recovered = timeout(Duration::from_secs(3), pool.acquire())
        .await
        .expect("recovery timed out")
        .expect("recovery acquire failed");
    let mut recovered = recovered;
    let pid = sqlx::query_scalar::<_, i32>("select pg_backend_pid()")
        .fetch_one(&mut *recovered)
        .await
        .expect("recovered backend query");
    assert_ne!(pid, first_pid.load(Ordering::SeqCst));
    assert_eq!(sequence.load(Ordering::SeqCst), 2);
    drop(recovered);
    assert_reusable(&pool).await;
    pool.close().await;
    json!({"outcome": "cancelled", "cancel_join_ms": cancel_ms,
           "after_connect_observed": true, "fresh_backend": true, "same_pool_reusable": true})
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let port: u16 = std::env::var("KEYLO_K0_PG_PORT")
        .expect("port")
        .parse()
        .expect("port");
    let database = std::env::var("KEYLO_K0_PG_DATABASE").expect("database");
    assert!(database.starts_with("keylo_k0_pool_"));
    let password = std::env::var("KEYLO_K0_PG_PASSWORD").expect("password");
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username("postgres")
        .password(&password)
        .database(&database)
        .ssl_mode(PgSslMode::Disable)
        .application_name("keylo-k0-connection-failure");
    let mut trials = Vec::with_capacity(TRIALS);
    for trial in 1..=TRIALS {
        trials.push(json!({"trial": trial,
            "handshake_timeout": handshake_timeout(&options, port).await,
            "post_permit_cancellation": cancel_after_connection(&options).await}));
    }
    println!(
        "{}",
        json!({"max_connections": 1, "acquire_timeout_ms": ACQUIRE_MS, "trials": trials})
    );
}
