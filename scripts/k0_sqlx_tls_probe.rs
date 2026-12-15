// Loopback-only SQLx TLS handshake timeout, refusal and verified recovery.
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::{Duration, Instant};
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const BUDGET_MS: u64 = 500;
const OUTER: Duration = Duration::from_secs(5);

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(OUTER, listener.accept())
        .await
        .expect("accept deadline")
        .expect("accept")
        .0
}

async fn ssl_request(stream: &mut TcpStream) {
    let mut request = [0_u8; 8];
    timeout(OUTER, stream.read_exact(&mut request))
        .await
        .expect("SSLRequest deadline")
        .expect("SSLRequest");
    assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
}

async fn trial(options: &PgConnectOptions, port: u16, wrong_ca: &str) -> serde_json::Value {
    // Negative control: client verification rejects the actual server's
    // certificate when configured with an unrelated trust root.
    let wrong = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(BUDGET_MS))
        .connect_lazy_with(options.clone().ssl_root_cert(wrong_ca));
    let err = timeout(OUTER, wrong.acquire())
        .await
        .expect("bad CA deadline")
        .expect_err("unrelated CA accepted");
    // The locked SQLx rustls adapter propagates certificate validation as
    // io::ErrorKind::InvalidData. Check the specific failure, not any IO error.
    assert!(
        matches!(&err, sqlx::Error::Io(io)
        if io.kind() == std::io::ErrorKind::InvalidData
        && io.to_string().contains("UnknownIssuer")),
        "unexpected wrong-CA error category"
    );
    wrong.close().await;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let proxy_port = listener.local_addr().expect("address").port();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(BUDGET_MS))
        .connect_lazy_with(options.clone().port(proxy_port));

    // First refuse the PostgreSQL SSLRequest. VerifyFull must not fall back.
    let contender = pool.clone();
    let refusal = tokio::spawn(async move { contender.acquire().await });
    let mut refused = accept(&listener).await;
    ssl_request(&mut refused).await;
    refused.write_all(b"N").await.expect("refuse TLS");
    assert!(matches!(
        timeout(OUTER, refusal)
            .await
            .expect("refusal deadline")
            .expect("refusal task"),
        Err(sqlx::Error::Tls(_))
    ));
    let mut next = [0_u8; 1];
    assert_eq!(
        timeout(OUTER, refused.read(&mut next))
            .await
            .expect("refusal EOF deadline")
            .expect("refusal EOF"),
        0
    );
    drop(refused);

    // Accept SSL negotiation and read an actual TLS handshake record and
    // ClientHello message type. Never respond with a ServerHello.
    let contender = pool.clone();
    let start = Instant::now();
    let stalled = tokio::spawn(async move { contender.acquire().await });
    let mut wire = accept(&listener).await;
    ssl_request(&mut wire).await;
    wire.write_all(b"S").await.expect("accept TLS");
    let mut header = [0_u8; 5];
    timeout(OUTER, wire.read_exact(&mut header))
        .await
        .expect("record deadline")
        .expect("record");
    assert_eq!(header[0], 22);
    assert_eq!(header[1], 3);
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    assert!((4..=16384).contains(&len));
    let mut payload = vec![0_u8; len];
    timeout(OUTER, wire.read_exact(&mut payload))
        .await
        .expect("hello deadline")
        .expect("hello");
    assert_eq!(payload[0], 1);
    assert!(matches!(
        timeout(OUTER, stalled)
            .await
            .expect("stall deadline")
            .expect("stall task"),
        Err(sqlx::Error::PoolTimedOut)
    ));
    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
    assert!(elapsed >= BUDGET_MS as f64);
    drop(wire);

    // The same pool, same address and same TLS policy now talk to a real
    // PostgreSQL with a certificate signed by the fixture CA.
    let proxy = tokio::spawn(async move {
        let mut front = accept(&listener).await;
        let mut back = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("fixture");
        copy_bidirectional(&mut front, &mut back).await
    });
    let (encrypted, value) = timeout(
        OUTER,
        sqlx::query_as::<_, (bool, i32)>(
            "select ssl, 1::integer from pg_stat_ssl where pid=pg_backend_pid()",
        )
        .fetch_one(&pool),
    )
    .await
    .expect("recovery deadline")
    .expect("verified recovery");
    assert!(encrypted);
    assert_eq!(value, 1);
    timeout(OUTER, pool.close()).await.expect("pool shutdown");
    let proxy_close = match timeout(OUTER, proxy)
        .await
        .expect("proxy shutdown")
        .expect("proxy task")
    {
        Ok(_) => "eof",
        // The authenticated query has already succeeded and the pool has
        // closed. Record TCP teardown rather than asserting graceful TLS close.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => "reset",
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => "broken_pipe",
        Err(_) => panic!("unexpected proxy teardown error"),
    };
    json!({"wrong_ca_rejected":true,"wrong_ca_outcome":"IoInvalidDataUnknownIssuer","ssl_refusal_rejected":true,
           "refusal_no_plaintext":true,"client_hello_observed":true,
           "stall_outcome":"PoolTimedOut","stall_elapsed_ms":elapsed,
           "same_pool_verified_tls_reusable":true,"pg_stat_ssl":true,"proxy_close":proxy_close})
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let port = std::env::var("KEYLO_K0_PG_PORT")
        .expect("port")
        .parse::<u16>()
        .expect("port");
    let database = std::env::var("KEYLO_K0_PG_DATABASE").expect("database");
    assert!(database.starts_with("keylo_k0_pool_"));
    let password = std::env::var("KEYLO_K0_PG_PASSWORD").expect("password");
    let ca = std::env::var("KEYLO_K0_TLS_CA").expect("ca");
    let wrong_ca = std::env::var("KEYLO_K0_TLS_WRONG_CA").expect("wrong ca");
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username("postgres")
        .password(&password)
        .database(&database)
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert(ca)
        .application_name("keylo-k0-tls");
    let mut trials = Vec::new();
    for i in 1..=5 {
        trials.push(json!({"trial":i,"result":trial(&options,port,&wrong_ca).await}));
    }
    println!(
        "{}",
        json!({"max_connections":1,"acquire_timeout_ms":BUDGET_MS,"trials":trials})
    );
}
