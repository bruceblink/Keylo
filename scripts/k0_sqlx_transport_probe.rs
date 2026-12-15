// Isolated SQLx established transport loss with an uncommitted write.
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::{Duration, Instant};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};

const LIMIT: Duration = Duration::from_secs(5);
const LOCK: i64 = 63920261215;

async fn trial(options: &PgConnectOptions, port: u16, index: i32) -> serde_json::Value {
    let control = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("control");
    let monitor = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("monitor");
    let mut locker = control.acquire().await.expect("locker");
    sqlx::query("select pg_advisory_lock($1)")
        .bind(LOCK)
        .execute(&mut *locker)
        .await
        .expect("hold lock");
    let blocker = sqlx::query_scalar::<_, i32>("select pg_backend_pid()")
        .fetch_one(&mut *locker)
        .await
        .expect("blocker");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("proxy");
    let proxy_port = listener.local_addr().expect("address").port();
    let (cut, trigger) = oneshot::channel::<()>();
    let proxy = tokio::spawn(async move {
        let (mut front, _) = listener.accept().await.expect("accept first");
        let mut back = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("server");
        tokio::select! {
            _ = copy_bidirectional(&mut front,&mut back) => panic!("transport ended before injection"),
            result = trigger => result.expect("cut signal"),
        }
        // Drop both TCP sides of the established transport. Do not send SQL cancellation.
        drop(front);
        drop(back);
        let (mut front, _) = listener.accept().await.expect("accept recovery");
        let mut back = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("new server");
        let result = copy_bidirectional(&mut front, &mut back).await;
        match result {
            Ok(_) => "eof",
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => "reset",
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => "broken_pipe",
            Err(_) => panic!("unexpected recovery proxy close"),
        }
    });
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect_lazy_with(options.clone().port(proxy_port));
    let mut tx = pool.begin().await.expect("begin");
    let original = sqlx::query_scalar::<_, i32>("select pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("original");
    sqlx::query("insert into k0_transport_marker(id) values ($1)")
        .bind(index)
        .execute(&mut *tx)
        .await
        .expect("uncommitted insert");
    let blocked = tokio::spawn(async move {
        let result = sqlx::query("select pg_advisory_xact_lock($1)")
            .bind(LOCK)
            .execute(&mut *tx)
            .await;
        // No COMMIT is issued, including after an unexpected result.
        drop(tx);
        result
    });
    timeout(LIMIT, async {
        loop {
            let seen = sqlx::query_scalar::<_, bool>("select $2 = any(pg_blocking_pids($1))")
                .bind(original)
                .bind(blocker)
                .fetch_one(&monitor)
                .await
                .expect("observe lock");
            if seen {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("lock observation deadline");
    let start = Instant::now();
    cut.send(()).expect("inject cut");
    let err = timeout(LIMIT, blocked)
        .await
        .expect("SQL error deadline")
        .expect("query task")
        .expect_err("query succeeded after transport loss");
    let error_kind = match err {
        sqlx::Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => "IoUnexpectedEof",
        sqlx::Error::Io(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            "IoConnectionReset"
        }
        sqlx::Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe => "IoBrokenPipe",
        _ => panic!("unexpected query error category"),
    };
    let error_ms = start.elapsed().as_secs_f64() * 1000.0;
    let still_blocked = sqlx::query_scalar::<_, bool>("select $2 = any(pg_blocking_pids($1))")
        .bind(original)
        .bind(blocker)
        .fetch_one(&monitor)
        .await
        .expect("observe after cut");
    assert!(
        sqlx::query_scalar::<_, bool>("select pg_advisory_unlock($1)")
            .bind(LOCK)
            .fetch_one(&mut *locker)
            .await
            .expect("release")
    );
    drop(locker);
    timeout(LIMIT, async {
        loop {
            if !sqlx::query_scalar::<_, bool>(
                "select exists (select 1 from pg_stat_activity where pid=$1)",
            )
            .bind(original)
            .fetch_one(&monitor)
            .await
            .expect("observe backend exit")
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("original backend did not exit");
    let (fresh, value) = timeout(
        LIMIT,
        sqlx::query_as::<_, (i32, i32)>("select pg_backend_pid(), 1::integer").fetch_one(&pool),
    )
    .await
    .expect("recovery deadline")
    .expect("recovery query");
    assert_ne!(fresh, original);
    assert_eq!(value, 1);
    let count =
        sqlx::query_scalar::<_, i64>("select count(*) from k0_transport_marker where id=$1")
            .bind(index)
            .fetch_one(&monitor)
            .await
            .expect("marker");
    assert_eq!(count, 0);
    timeout(LIMIT, pool.close()).await.expect("pool close");
    let proxy_close = timeout(LIMIT, proxy)
        .await
        .expect("proxy deadline")
        .expect("proxy task");
    control.close().await;
    monitor.close().await;
    json!({"blocked_before_cut":true,"query_error":error_kind,"error_ms":error_ms,
           "still_blocked_after_cut_before_release":still_blocked,
           "original_backend_exited_after_release":true,"fresh_backend":true,
           "same_pool_reusable":true,"uncommitted_marker_absent":true,"proxy_close":proxy_close})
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
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username("postgres")
        .password(&password)
        .database(&database)
        .ssl_mode(PgSslMode::Disable)
        .application_name("keylo-k0-transport");
    let setup = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("setup");
    sqlx::query("create table k0_transport_marker(id integer primary key)")
        .execute(&setup)
        .await
        .expect("table");
    setup.close().await;
    let mut trials = Vec::new();
    for i in 1..=5 {
        trials.push(json!({"trial":i,"result":trial(&options,port,i).await}));
    }
    println!(
        "{}",
        json!({"max_connections":1,"acquire_timeout_ms":3000,"trials":trials})
    );
}
