// Disposable plaintext SQLx transaction: distinguish COMMIT not forwarded
// from a server-confirmed COMMIT whose acknowledgement never reaches SQLx.
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::{Duration, Instant};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const LIMIT: Duration = Duration::from_secs(5);
const MAX_FRAME: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    BeforeCommit,
    AfterCommit,
}

async fn packet(reader: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let len = reader.read_u32().await.expect("frame length") as usize;
    assert!((4..=MAX_FRAME).contains(&len));
    let mut frame = vec![0; len];
    frame[..4].copy_from_slice(&(len as u32).to_be_bytes());
    reader
        .read_exact(&mut frame[4..])
        .await
        .expect("frame body");
    frame
}

async fn relay(listener: TcpListener, port: u16, cut: Cut) -> &'static str {
    let (front, _) = listener.accept().await.expect("front");
    let back = TcpStream::connect(("127.0.0.1", port)).await.expect("back");
    let (mut fr, mut fw) = front.into_split();
    let (mut br, mut bw) = back.into_split();
    // First packet has no type tag. TLS is explicitly disabled.
    let startup = packet(&mut fr).await;
    assert_eq!(&startup[4..8], &196608u32.to_be_bytes());
    bw.write_all(&startup).await.expect("startup");
    let mut outbound = tokio::spawn(async move {
        loop {
            let tag = fr.read_u8().await.expect("frontend tag");
            let frame = packet(&mut fr).await;
            let commit = tag == b'Q' && frame[4..] == *b"COMMIT\0";
            if commit && cut == Cut::BeforeCommit {
                return "commit_not_forwarded";
            }
            bw.write_u8(tag).await.expect("frontend type");
            bw.write_all(&frame).await.expect("frontend body");
        }
    });
    let mut inbound = tokio::spawn(async move {
        loop {
            let tag = br.read_u8().await.expect("backend tag");
            let frame = packet(&mut br).await;
            // CommandComplete contains exact COMMIT command tag. Never send
            // this frame or subsequent readiness to the client in this arm.
            if tag == b'C' && frame[4..] == *b"COMMIT\0" && cut == Cut::AfterCommit {
                return "commit_complete_not_forwarded";
            }
            fw.write_u8(tag).await.expect("backend type");
            fw.write_all(&frame).await.expect("backend body");
        }
    });
    let outcome = tokio::select! {
        value = &mut outbound => {
            inbound.abort();
            let _ = inbound.await;
            value.expect("outbound task")
        },
        value = &mut inbound => {
            outbound.abort();
            let _ = outbound.await;
            value.expect("inbound task")
        }
    };
    // Owned halves have been dropped before recovery accepts a new TCP stream.
    let (mut front, _) = listener.accept().await.expect("recovery front");
    let mut back = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("recovery back");
    match copy_bidirectional(&mut front, &mut back).await {
        Ok(_) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            ()
        }
        Err(_) => panic!("unexpected recovery relay error"),
    }
    outcome
}

async fn trial(options: &PgConnectOptions, port: u16, index: i32, cut: Cut) -> serde_json::Value {
    let monitor = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("monitor");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("listener");
    let proxy_port = listener.local_addr().expect("address").port();
    let proxy = tokio::spawn(relay(listener, port, cut));
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect_lazy_with(options.clone().port(proxy_port));
    let mut tx = pool.begin().await.expect("begin");
    let original = sqlx::query_scalar::<_, i32>("select pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");
    sqlx::query("insert into k0_commit_marker(id) values ($1)")
        .bind(index)
        .execute(&mut *tx)
        .await
        .expect("insert");
    let count = || {
        sqlx::query_scalar::<_, i64>("select count(*) from k0_commit_marker where id=$1")
            .bind(index)
            .fetch_one(&monitor)
    };
    assert_eq!(count().await.expect("before commit"), 0);
    let start = Instant::now();
    let err = timeout(LIMIT, tx.commit())
        .await
        .expect("client commit error deadline")
        .expect_err("acknowledgement unexpectedly received");
    let error_ms = start.elapsed().as_secs_f64() * 1000.0;
    let error_kind = match err {
        sqlx::Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => "IoUnexpectedEof",
        sqlx::Error::Io(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            "IoConnectionReset"
        }
        sqlx::Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe => "IoBrokenPipe",
        _ => panic!("unexpected commit error category"),
    };
    timeout(LIMIT, async {
        loop {
            let present = sqlx::query_scalar::<_, bool>(
                "select exists (select 1 from pg_stat_activity where pid=$1)",
            )
            .bind(original)
            .fetch_one(&monitor)
            .await
            .expect("backend exit");
            if !present {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("original backend exit deadline");
    let observed = count().await.expect("independent outcome");
    assert_eq!(observed, if cut == Cut::BeforeCommit { 0 } else { 1 });
    let (fresh, value) = timeout(
        LIMIT,
        sqlx::query_as::<_, (i32, i32)>("select pg_backend_pid(), 1::integer").fetch_one(&pool),
    )
    .await
    .expect("pool recovery deadline")
    .expect("pool recovery");
    assert_ne!(fresh, original);
    assert_eq!(value, 1);
    timeout(LIMIT, pool.close()).await.expect("pool close");
    let injection = timeout(LIMIT, proxy)
        .await
        .expect("relay deadline")
        .expect("relay");
    monitor.close().await;
    json!({"commit_error":error_kind,"error_ms":error_ms,"injection":injection,
           "independent_rows_after_cut":observed,"original_backend_exited":true,"fresh_backend":true,
           "same_pool_reusable":true,"uncommitted_row_invisible":true})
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
        .application_name("keylo-k0-commit");
    let setup = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("setup");
    sqlx::query("create table k0_commit_marker(id integer primary key)")
        .execute(&setup)
        .await
        .expect("table");
    let mut control = setup.begin().await.expect("control begin");
    sqlx::query("insert into k0_commit_marker values (0)")
        .execute(&mut *control)
        .await
        .expect("control insert");
    control.commit().await.expect("control commit ack");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from k0_commit_marker where id=0")
            .fetch_one(&setup)
            .await
            .expect("control visible"),
        1
    );
    setup.close().await;
    let mut trials = Vec::new();
    for i in 1..=5 {
        trials.push(
            json!({"trial":i,"before_commit":trial(&options,port,2*i-1,Cut::BeforeCommit).await,
            "after_commit":trial(&options,port,2*i,Cut::AfterCommit).await}),
        );
    }
    println!(
        "{}",
        json!({"max_connections":1,"acquire_timeout_ms":3000,"direct_commit_control":true,"trials":trials})
    );
}
