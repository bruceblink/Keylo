//! Tokio lifecycle for the optional machine revocation Redis Streams consumer.
//!
//! This module owns one explicitly configured consumer task. It does not
//! create a process supervisor, query the database, or decide authorization.
//! Redis errors retain the last successfully applied cursor and retry with a
//! bounded backoff. Shutdown cancels the task and waits for it.

use crate::machine_connection_runtime::MachineConnectionRuntime;
use crate::machine_revocation_stream::{
    MachineRevocationStreamConsumer, MachineRevocationStreamConsumerReport,
    MachineRevocationStreamError, INITIAL_CURSOR, MAX_READ_COUNT,
};
use redis::Client;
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

/// Return whether the runtime task applies to the current listener setup.
/// Empty Redis values are treated as unconfigured.
pub fn should_start(machine_listener_enabled: bool, redis_url: Option<&str>) -> bool {
    machine_listener_enabled && redis_url.is_some_and(|value| !value.trim().is_empty())
}

/// Explicit configuration for one machine revocation stream task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationStreamRuntimeConfig {
    pub initial_cursor: String,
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
            initial_cursor: INITIAL_CURSOR.to_owned(),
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
    Redis(redis::RedisError),
    Stream(MachineRevocationStreamError),
    InvalidConfiguration(&'static str),
}

impl fmt::Display for MachineRevocationStreamRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redis(error) => write!(
                formatter,
                "machine_revocation_stream_runtime_redis: {error}"
            ),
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

impl std::error::Error for MachineRevocationStreamRuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Redis(error) => Some(error),
            Self::Stream(error) => Some(error),
            Self::InvalidConfiguration(_) => None,
        }
    }
}

impl From<redis::RedisError> for MachineRevocationStreamRuntimeError {
    fn from(error: redis::RedisError) -> Self {
        Self::Redis(error)
    }
}

impl From<MachineRevocationStreamError> for MachineRevocationStreamRuntimeError {
    fn from(error: MachineRevocationStreamError) -> Self {
        Self::Stream(error)
    }
}

struct RuntimeCursor {
    cursor: Mutex<String>,
}

/// Owned lifecycle for one optional Redis Streams consumer task.
pub struct MachineRevocationStreamRuntime {
    cancellation: CancellationToken,
    cursor: Arc<RuntimeCursor>,
    handle: JoinHandle<()>,
    shutdown_timeout: Duration,
}

impl MachineRevocationStreamRuntime {
    /// Start the consumer with the default bounded replay and retry settings.
    pub fn start(
        redis_url: &str,
        machine_runtime: MachineConnectionRuntime,
    ) -> Result<Self, MachineRevocationStreamRuntimeError> {
        Self::start_with_config(
            redis_url,
            machine_runtime,
            MachineRevocationStreamRuntimeConfig::default(),
        )
    }

    /// Start with explicit settings. Redis is not contacted until the task
    /// polls, so startup remains bounded when Redis is temporarily unavailable.
    pub fn start_with_config(
        redis_url: &str,
        machine_runtime: MachineConnectionRuntime,
        config: MachineRevocationStreamRuntimeConfig,
    ) -> Result<Self, MachineRevocationStreamRuntimeError> {
        config.validate()?;
        let client = Client::open(redis_url)?;
        MachineRevocationStreamConsumer::new(
            client.clone(),
            machine_runtime.clone(),
            &config.initial_cursor,
            config.page_count,
            config.drain_timeout,
            config.idle_poll_interval,
        )?;

        let cancellation = CancellationToken::new();
        let task_cancellation = cancellation.clone();
        let cursor = Arc::new(RuntimeCursor {
            cursor: Mutex::new(config.initial_cursor.clone()),
        });
        let task_cursor = Arc::clone(&cursor);
        let task_config = config.clone();
        let handle = tokio::spawn(async move {
            run_consumer_loop(
                client,
                machine_runtime,
                task_config,
                task_cancellation,
                task_cursor,
            )
            .await;
        });

        Ok(Self {
            cancellation,
            cursor,
            handle,
            shutdown_timeout: config.shutdown_timeout,
        })
    }

    /// Return the last successfully applied Redis cursor.
    pub fn cursor(&self) -> String {
        self.cursor
            .cursor
            .lock()
            .expect("machine revocation stream cursor mutex must not be poisoned")
            .clone()
    }

    /// Cancel and await the consumer task. A stuck Redis operation is aborted
    /// after the configured timeout so shutdown cannot leak a background task.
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
    client: Client,
    machine_runtime: MachineConnectionRuntime,
    config: MachineRevocationStreamRuntimeConfig,
    cancellation: CancellationToken,
    cursor: Arc<RuntimeCursor>,
) {
    let mut current_cursor = config.initial_cursor;
    let mut retry_backoff = config.retry_backoff;

    loop {
        if cancellation.is_cancelled() {
            return;
        }
        let mut consumer = match MachineRevocationStreamConsumer::new(
            client.clone(),
            machine_runtime.clone(),
            &current_cursor,
            config.page_count,
            config.drain_timeout,
            config.idle_poll_interval,
        ) {
            Ok(consumer) => consumer,
            Err(error) => {
                tracing::error!(%error, "machine revocation stream consumer configuration failed");
                if wait_for_retry(&cancellation, retry_backoff).await {
                    return;
                }
                retry_backoff = next_backoff(retry_backoff, config.max_retry_backoff);
                continue;
            }
        };

        match consumer.run_until_cancel(&cancellation).await {
            Ok(report) => {
                record_report(&cursor, &report);
                return;
            }
            Err(error) => {
                current_cursor = consumer.cursor().to_owned();
                set_cursor(&cursor, &current_cursor);
                tracing::error!(
                    %error,
                    cursor = %current_cursor,
                    retry_backoff_ms = retry_backoff.as_millis(),
                    "machine revocation stream consumer stopped; retrying"
                );
                if wait_for_retry(&cancellation, retry_backoff).await {
                    return;
                }
                retry_backoff = next_backoff(retry_backoff, config.max_retry_backoff);
            }
        }
    }
}

fn record_report(cursor: &RuntimeCursor, report: &MachineRevocationStreamConsumerReport) {
    set_cursor(cursor, report.next_cursor());
}

fn set_cursor(cursor: &RuntimeCursor, value: &str) {
    *cursor
        .cursor
        .lock()
        .expect("machine revocation stream cursor mutex must not be poisoned") = value.to_owned();
}

async fn wait_for_retry(cancellation: &CancellationToken, backoff: Duration) -> bool {
    tokio::select! {
        _ = cancellation.cancelled() => true,
        _ = tokio::time::sleep(backoff) => false,
    }
}

fn next_backoff(current: Duration, maximum: Duration) -> Duration {
    current.checked_mul(2).unwrap_or(maximum).min(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_backoff_doubles_and_stops_at_the_bound() {
        assert_eq!(
            next_backoff(Duration::from_millis(100), Duration::from_secs(1)),
            Duration::from_millis(200)
        );
        assert_eq!(
            next_backoff(Duration::from_millis(800), Duration::from_secs(1)),
            Duration::from_secs(1)
        );
        assert_eq!(
            next_backoff(Duration::from_secs(1), Duration::from_secs(1)),
            Duration::from_secs(1)
        );
    }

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

    #[test]
    fn startup_condition_requires_machine_listener_and_redis_url() {
        assert!(!should_start(false, Some("redis://127.0.0.1:6379/")));
        assert!(!should_start(true, None));
        assert!(!should_start(true, Some("  ")));
        assert!(should_start(true, Some("redis://127.0.0.1:6379/")));
    }

    #[tokio::test]
    async fn shutdown_cancels_an_unavailable_redis_task() {
        let config = MachineRevocationStreamRuntimeConfig {
            idle_poll_interval: Duration::from_millis(1),
            retry_backoff: Duration::from_millis(1),
            max_retry_backoff: Duration::from_millis(2),
            shutdown_timeout: Duration::from_secs(1),
            ..Default::default()
        };
        let runtime = MachineRevocationStreamRuntime::start_with_config(
            "redis://127.0.0.1:1/",
            MachineConnectionRuntime::new(),
            config,
        )
        .expect("Redis URL and runtime configuration must parse");
        let mut runtime = runtime;
        runtime.shutdown().await;
    }
}
