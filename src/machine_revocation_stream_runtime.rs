//! Own the PostgreSQL revocation replay task for a machine listener.
//!
//! Failures retain the last applied cursor and retry with bounded backoff.
//! A process restart starts at zero to rebuild local revocation state.

use crate::machine_connection_runtime::MachineConnectionRuntime;
use crate::machine_revocation_stream::{
    MachineRevocationStreamConsumer, MachineRevocationStreamError, INITIAL_CURSOR, MAX_READ_COUNT,
};
use sqlx::PgPool;
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_PAGE_COUNT: usize = 64;
pub const DEFAULT_IDLE_POLL_INTERVAL: Duration = Duration::from_millis(500);
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(100);
pub const DEFAULT_MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationStreamRuntimeConfig {
    pub initial_cursor: i64,
    pub page_count: usize,
    pub drain_timeout: Duration,
    pub idle_poll_interval: Duration,
    pub retry_backoff: Duration,
    pub max_retry_backoff: Duration,
    pub shutdown_timeout: Duration,
}

impl Default for MachineRevocationStreamRuntimeConfig {
    fn default() -> Self {
        Self {
            initial_cursor: INITIAL_CURSOR,
            page_count: DEFAULT_PAGE_COUNT,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            idle_poll_interval: DEFAULT_IDLE_POLL_INTERVAL,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            max_retry_backoff: DEFAULT_MAX_RETRY_BACKOFF,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
        }
    }
}

impl MachineRevocationStreamRuntimeConfig {
    fn validate(&self) -> Result<(), MachineRevocationStreamRuntimeError> {
        if self.page_count == 0 || self.page_count > MAX_READ_COUNT {
            return Err(MachineRevocationStreamRuntimeError::InvalidConfiguration(
                "page_count",
            ));
        }
        if self.idle_poll_interval.is_zero() {
            return Err(MachineRevocationStreamRuntimeError::InvalidConfiguration(
                "idle_poll_interval",
            ));
        }
        if self.retry_backoff.is_zero()
            || self.max_retry_backoff.is_zero()
            || self.retry_backoff > self.max_retry_backoff
        {
            return Err(MachineRevocationStreamRuntimeError::InvalidConfiguration(
                "retry_backoff",
            ));
        }
        if self.shutdown_timeout.is_zero() {
            return Err(MachineRevocationStreamRuntimeError::InvalidConfiguration(
                "shutdown_timeout",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum MachineRevocationStreamRuntimeError {
    Stream(MachineRevocationStreamError),
    InvalidConfiguration(&'static str),
}

impl fmt::Display for MachineRevocationStreamRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream(error) => write!(
                formatter,
                "machine_revocation_stream_runtime_stream: {error}"
            ),
            Self::InvalidConfiguration(field) => write!(
                formatter,
                "machine_revocation_stream_runtime_config_invalid:{field}"
            ),
        }
    }
}

impl std::error::Error for MachineRevocationStreamRuntimeError {}

impl From<MachineRevocationStreamError> for MachineRevocationStreamRuntimeError {
    fn from(error: MachineRevocationStreamError) -> Self {
        Self::Stream(error)
    }
}

/// Own the cancellation and shutdown of one independent consumer.
pub struct MachineRevocationStreamRuntime {
    cancellation: CancellationToken,
    cursor: Arc<Mutex<i64>>,
    handle: JoinHandle<()>,
    shutdown_timeout: Duration,
}

impl MachineRevocationStreamRuntime {
    pub fn start(
        pool: PgPool,
        machine_runtime: MachineConnectionRuntime,
    ) -> Result<Self, MachineRevocationStreamRuntimeError> {
        Self::start_with_config(
            pool,
            machine_runtime,
            MachineRevocationStreamRuntimeConfig::default(),
        )
    }

    /// Start without waiting for a database connection. Errors retry in the task.
    pub fn start_with_config(
        pool: PgPool,
        machine_runtime: MachineConnectionRuntime,
        config: MachineRevocationStreamRuntimeConfig,
    ) -> Result<Self, MachineRevocationStreamRuntimeError> {
        config.validate()?;
        let consumer = MachineRevocationStreamConsumer::new(
            pool,
            machine_runtime,
            config.initial_cursor,
            config.page_count,
            config.drain_timeout,
            config.idle_poll_interval,
        )?;
        let cancellation = CancellationToken::new();
        let cursor = Arc::new(Mutex::new(config.initial_cursor));
        let handle = tokio::spawn(run_consumer_loop(
            consumer,
            config.clone(),
            cancellation.clone(),
            Arc::clone(&cursor),
        ));
        Ok(Self {
            cancellation,
            cursor,
            handle,
            shutdown_timeout: config.shutdown_timeout,
        })
    }

    pub fn cursor(&self) -> i64 {
        *self
            .cursor
            .lock()
            .expect("machine revocation cursor mutex must not be poisoned")
    }

    pub async fn shutdown(&mut self) {
        self.cancellation.cancel();
        if timeout(self.shutdown_timeout, &mut self.handle)
            .await
            .is_err()
        {
            self.handle.abort();
            let _ = (&mut self.handle).await;
        }
    }
}

async fn run_consumer_loop(
    mut consumer: MachineRevocationStreamConsumer,
    config: MachineRevocationStreamRuntimeConfig,
    cancellation: CancellationToken,
    cursor: Arc<Mutex<i64>>,
) {
    let mut backoff = config.retry_backoff;
    let mut retrying = false;
    tracing::info!("machine revocation consumer started");
    loop {
        let result = tokio::select! {
            biased;
            _ = cancellation.cancelled() => break,
            result = consumer.poll_once() => result,
        };
        match result {
            Ok(report) => {
                *cursor
                    .lock()
                    .expect("machine revocation cursor mutex must not be poisoned") =
                    consumer.cursor();
                if retrying {
                    tracing::info!("machine revocation consumer recovered");
                }
                retrying = false;
                backoff = config.retry_backoff;
                if report.event_count() != 0 {
                    continue;
                }
                if wait_for_retry(&cancellation, config.idle_poll_interval).await {
                    break;
                }
            }
            Err(error) => {
                if !retrying {
                    tracing::warn!(%error, cursor = consumer.cursor(), "machine revocation consumer failed; retrying");
                }
                retrying = true;
                if wait_for_retry(&cancellation, backoff).await {
                    break;
                }
                backoff = backoff
                    .checked_mul(2)
                    .unwrap_or(config.max_retry_backoff)
                    .min(config.max_retry_backoff);
            }
        }
    }
    tracing::info!("machine revocation consumer stopped");
}

async fn wait_for_retry(cancellation: &CancellationToken, backoff: Duration) -> bool {
    tokio::select! {
        _ = cancellation.cancelled() => true,
        _ = tokio::time::sleep(backoff) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_rejects_invalid_bounds() {
        let config = MachineRevocationStreamRuntimeConfig {
            page_count: MAX_READ_COUNT + 1,
            ..Default::default()
        };
        assert!(matches!(
            config.validate(),
            Err(MachineRevocationStreamRuntimeError::InvalidConfiguration(
                "page_count"
            ))
        ));
        let config = MachineRevocationStreamRuntimeConfig {
            retry_backoff: Duration::from_secs(2),
            max_retry_backoff: Duration::from_secs(1),
            ..Default::default()
        };
        assert!(matches!(
            config.validate(),
            Err(MachineRevocationStreamRuntimeError::InvalidConfiguration(
                "retry_backoff"
            ))
        ));
    }
}
