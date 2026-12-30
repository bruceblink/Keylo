//! Bounded PostgreSQL replay for machine certificate revocations.
//!
//! Each instance keeps its own cursor. The publication sequence is assigned
//! under the publisher's transaction lock, so committed entries form a safe
//! replay order. A restarted process replays from zero.

use crate::{
    db::set_global_scope,
    machine_connection::MachineRevocationResult,
    machine_connection_runtime::{
        MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
    },
};
use sqlx::PgPool;
use std::{fmt, time::Duration};
use tokio_util::sync::CancellationToken;

pub const MAX_READ_COUNT: usize = 256;
pub const INITIAL_CURSOR: i64 = 0;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationStreamPage {
    next_cursor: i64,
    events: Vec<MachineRevocationEvent>,
}

impl MachineRevocationStreamPage {
    /// Construct a page from validated events and a nonnegative cursor.
    pub fn from_parts(
        next_cursor: i64,
        events: Vec<MachineRevocationEvent>,
    ) -> Result<Self, MachineRevocationStreamError> {
        validate_cursor(next_cursor)?;
        Ok(Self {
            next_cursor,
            events,
        })
    }

    pub fn next_cursor(&self) -> i64 {
        self.next_cursor
    }

    pub fn events(&self) -> &[MachineRevocationEvent] {
        &self.events
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationReplayReport {
    next_cursor: i64,
    event_count: usize,
    applied_count: usize,
    stale_count: usize,
}

impl MachineRevocationReplayReport {
    pub fn next_cursor(&self) -> i64 {
        self.next_cursor
    }

    pub fn event_count(&self) -> usize {
        self.event_count
    }

    pub fn applied_count(&self) -> usize {
        self.applied_count
    }

    pub fn stale_count(&self) -> usize {
        self.stale_count
    }
}

#[derive(Debug)]
pub enum MachineRevocationStreamError {
    Database(sqlx::Error),
    Runtime(MachineConnectionRuntimeError),
    InvalidCursor,
    InvalidCount,
    InvalidPollInterval,
    InvalidEpoch,
}

impl fmt::Display for MachineRevocationStreamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => {
                write!(formatter, "machine_revocation_stream_database: {error}")
            }
            Self::Runtime(error) => write!(formatter, "machine_revocation_stream_runtime: {error}"),
            Self::InvalidCursor => formatter.write_str("machine_revocation_stream_cursor_invalid"),
            Self::InvalidCount => formatter.write_str("machine_revocation_stream_count_invalid"),
            Self::InvalidPollInterval => {
                formatter.write_str("machine_revocation_stream_poll_interval_invalid")
            }
            Self::InvalidEpoch => formatter.write_str("machine_revocation_stream_epoch_invalid"),
        }
    }
}

impl std::error::Error for MachineRevocationStreamError {}

impl From<sqlx::Error> for MachineRevocationStreamError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<MachineConnectionRuntimeError> for MachineRevocationStreamError {
    fn from(error: MachineConnectionRuntimeError) -> Self {
        Self::Runtime(error)
    }
}

/// Read a bounded page in publication order. Invalid rows fail the whole page.
pub async fn read_after(
    pool: &PgPool,
    last_id: i64,
    count: usize,
) -> Result<MachineRevocationStreamPage, MachineRevocationStreamError> {
    validate_cursor(last_id)?;
    validate_count(count)?;
    let mut transaction = pool.begin().await?;
    set_global_scope(&mut transaction).await.map_err(|error| {
        MachineRevocationStreamError::Database(sqlx::Error::Protocol(error.to_string()))
    })?;
    let rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT stream.id, outbox.id, outbox.certificate_sha256
         FROM machine_revocation_stream AS stream
         JOIN machine_revocation_outbox AS outbox ON outbox.id = stream.outbox_id
         WHERE stream.id > $1 ORDER BY stream.id LIMIT $2",
    )
    .bind(last_id)
    .bind(count as i64)
    .fetch_all(&mut *transaction)
    .await?;
    let mut next_cursor = last_id;
    let mut events = Vec::with_capacity(rows.len());
    for (id, epoch, fingerprint) in rows {
        let epoch = u64::try_from(epoch).map_err(|_| MachineRevocationStreamError::InvalidEpoch)?;
        events.push(MachineRevocationEvent::new(fingerprint, epoch)?);
        next_cursor = id;
    }
    transaction.commit().await?;
    MachineRevocationStreamPage::from_parts(next_cursor, events)
}

/// Apply a page in order. An error leaves the caller's cursor unchanged.
pub fn apply_page(
    runtime: &MachineConnectionRuntime,
    page: &MachineRevocationStreamPage,
    drain_timeout: Duration,
) -> Result<MachineRevocationReplayReport, MachineRevocationStreamError> {
    let mut applied_count = 0;
    let mut stale_count = 0;
    for event in page.events() {
        match runtime.apply_revocation_event(event, drain_timeout)? {
            MachineRevocationResult::Applied { .. } => applied_count += 1,
            MachineRevocationResult::IgnoredStale { .. } => stale_count += 1,
        }
    }
    Ok(MachineRevocationReplayReport {
        next_cursor: page.next_cursor(),
        event_count: page.events().len(),
        applied_count,
        stale_count,
    })
}

/// Read and apply one page without starting background work.
pub async fn replay_page(
    pool: &PgPool,
    runtime: &MachineConnectionRuntime,
    last_id: i64,
    count: usize,
    drain_timeout: Duration,
) -> Result<MachineRevocationReplayReport, MachineRevocationStreamError> {
    let page = read_after(pool, last_id, count).await?;
    apply_page(runtime, &page, drain_timeout)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationStreamConsumerReport {
    next_cursor: i64,
    page_count: usize,
    event_count: usize,
    applied_count: usize,
    stale_count: usize,
}

impl MachineRevocationStreamConsumerReport {
    fn new(next_cursor: i64) -> Self {
        Self {
            next_cursor,
            page_count: 0,
            event_count: 0,
            applied_count: 0,
            stale_count: 0,
        }
    }

    fn record(&mut self, page: &MachineRevocationReplayReport) {
        self.next_cursor = page.next_cursor();
        self.page_count += 1;
        self.event_count += page.event_count();
        self.applied_count += page.applied_count();
        self.stale_count += page.stale_count();
    }

    pub fn next_cursor(&self) -> i64 {
        self.next_cursor
    }
    pub fn page_count(&self) -> usize {
        self.page_count
    }
    pub fn event_count(&self) -> usize {
        self.event_count
    }
    pub fn applied_count(&self) -> usize {
        self.applied_count
    }
    pub fn stale_count(&self) -> usize {
        self.stale_count
    }
}

/// Independently replay the committed stream for one machine listener.
pub struct MachineRevocationStreamConsumer {
    pool: PgPool,
    runtime: MachineConnectionRuntime,
    cursor: i64,
    count: usize,
    drain_timeout: Duration,
    idle_poll_interval: Duration,
}

impl MachineRevocationStreamConsumer {
    pub fn new(
        pool: PgPool,
        runtime: MachineConnectionRuntime,
        last_id: i64,
        count: usize,
        drain_timeout: Duration,
        idle_poll_interval: Duration,
    ) -> Result<Self, MachineRevocationStreamError> {
        validate_cursor(last_id)?;
        validate_count(count)?;
        if idle_poll_interval.is_zero() {
            return Err(MachineRevocationStreamError::InvalidPollInterval);
        }
        Ok(Self {
            pool,
            runtime,
            cursor: last_id,
            count,
            drain_timeout,
            idle_poll_interval,
        })
    }

    pub fn cursor(&self) -> i64 {
        self.cursor
    }

    /// Advance only after the complete page has been applied successfully.
    pub async fn poll_once(
        &mut self,
    ) -> Result<MachineRevocationReplayReport, MachineRevocationStreamError> {
        let report = replay_page(
            &self.pool,
            &self.runtime,
            self.cursor,
            self.count,
            self.drain_timeout,
        )
        .await?;
        self.cursor = report.next_cursor();
        Ok(report)
    }

    /// Stop on cancellation or return an error with the last successful cursor retained.
    pub async fn run_until_cancel(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<MachineRevocationStreamConsumerReport, MachineRevocationStreamError> {
        let mut report = MachineRevocationStreamConsumerReport::new(self.cursor);
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => return Ok(report),
                page = self.poll_once() => {
                    let page = page?;
                    report.record(&page);
                    if page.event_count() == 0 {
                        tokio::select! {
                            _ = cancellation.cancelled() => return Ok(report),
                            _ = tokio::time::sleep(self.idle_poll_interval) => {},
                        }
                    }
                }
            }
        }
    }
}

fn validate_cursor(cursor: i64) -> Result<(), MachineRevocationStreamError> {
    if cursor < 0 {
        return Err(MachineRevocationStreamError::InvalidCursor);
    }
    Ok(())
}

fn validate_count(count: usize) -> Result<(), MachineRevocationStreamError> {
    if count == 0 || count > MAX_READ_COUNT {
        return Err(MachineRevocationStreamError::InvalidCount);
    }
    Ok(())
}
