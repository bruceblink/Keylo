//! Consumer validation and failure behavior without a running database.

use keylo::{
    machine_connection_runtime::MachineConnectionRuntime,
    machine_revocation_stream::{
        MachineRevocationStreamConsumer, MachineRevocationStreamError, INITIAL_CURSOR,
        MAX_READ_COUNT,
    },
    machine_revocation_stream_runtime::MachineRevocationStreamRuntime,
};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use tokio::time::timeout;

fn unavailable_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(150))
        .connect_lazy("postgres://127.0.0.1:1/keylo")
        .unwrap()
}

#[tokio::test]
async fn constructor_rejects_invalid_cursor_count_and_interval() {
    let pool = unavailable_pool();
    let runtime = MachineConnectionRuntime::new();
    let make = |cursor, count, interval| {
        MachineRevocationStreamConsumer::new(
            pool.clone(),
            runtime.clone(),
            cursor,
            count,
            Duration::ZERO,
            interval,
        )
    };
    let interval = Duration::from_millis(1);
    assert!(matches!(
        make(-1, 1, interval),
        Err(MachineRevocationStreamError::InvalidCursor)
    ));
    assert!(matches!(
        make(INITIAL_CURSOR, 0, interval),
        Err(MachineRevocationStreamError::InvalidCount)
    ));
    assert!(matches!(
        make(INITIAL_CURSOR, MAX_READ_COUNT + 1, interval),
        Err(MachineRevocationStreamError::InvalidCount)
    ));
    assert!(matches!(
        make(INITIAL_CURSOR, 1, Duration::ZERO),
        Err(MachineRevocationStreamError::InvalidPollInterval)
    ));
}

#[tokio::test]
async fn unavailable_database_preserves_cursor_and_shutdown_is_bounded() {
    let pool = unavailable_pool();
    let mut consumer = MachineRevocationStreamConsumer::new(
        pool.clone(),
        MachineConnectionRuntime::new(),
        17,
        1,
        Duration::from_secs(1),
        Duration::from_millis(1),
    )
    .unwrap();
    let error = timeout(Duration::from_secs(2), consumer.poll_once())
        .await
        .expect("failed database read must finish")
        .unwrap_err();
    assert!(matches!(error, MachineRevocationStreamError::Database(_)));
    assert_eq!(consumer.cursor(), 17);
    let mut runtime =
        MachineRevocationStreamRuntime::start(pool, MachineConnectionRuntime::new()).unwrap();
    timeout(Duration::from_secs(2), runtime.shutdown())
        .await
        .expect("shutdown must finish");
    assert_eq!(runtime.cursor(), INITIAL_CURSOR);
}
