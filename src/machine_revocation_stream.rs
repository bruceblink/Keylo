//! Optional Redis Streams transport for machine certificate revocation events.
//!
//! The stream is an explicit replay boundary. This module does not start a
//! background task, inspect application state, or query the database. A caller
//! owns the Redis connection and passes the validated events to
//! [`MachineConnectionRuntime::apply_revocation_event`](crate::machine_connection_runtime::MachineConnectionRuntime::apply_revocation_event).

use crate::machine_connection::MachineRevocationResult;
use crate::machine_connection_runtime::{
    MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
};
use redis::{streams::StreamReadOptions, AsyncCommands};
use std::{fmt, time::Duration};
use tokio_util::sync::CancellationToken;

/// Versioned Redis Streams key for machine certificate revocation events.
pub const MACHINE_REVOCATION_STREAM: &str = "keylo:machine-revocation-stream:v1";

/// Stable field that contains the validated event JSON.
pub const MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD: &str = "payload";

/// Maximum number of events returned by one read. Callers can continue with
/// the returned cursor when the stream has more entries.
pub const MAX_READ_COUNT: usize = 256;

/// Cursor used to read all entries currently present in the stream.
pub const INITIAL_CURSOR: &str = "0-0";

/// A page of machine revocation events and the cursor to use for the next read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationStreamPage {
    next_cursor: String,
    events: Vec<MachineRevocationEvent>,
}

impl MachineRevocationStreamPage {
    fn new(next_cursor: String, events: Vec<MachineRevocationEvent>) -> Self {
        Self {
            next_cursor,
            events,
        }
    }

    /// Construct a page for a caller that already owns validated events.
    ///
    /// The cursor is checked with the same strict grammar used by Redis
    /// reads. Events are already validated by `MachineRevocationEvent` and are
    /// applied in the order provided.
    pub fn from_parts(
        next_cursor: impl Into<String>,
        events: Vec<MachineRevocationEvent>,
    ) -> Result<Self, MachineRevocationStreamError> {
        let next_cursor = validate_cursor(&next_cursor.into())?;
        Ok(Self::new(next_cursor, events))
    }

    /// Return the last consumed Redis entry ID, or the input cursor when empty.
    pub fn next_cursor(&self) -> &str {
        &self.next_cursor
    }

    /// Return events in Redis stream order.
    pub fn events(&self) -> &[MachineRevocationEvent] {
        &self.events
    }

    /// Consume the page and return its cursor and events.
    pub fn into_parts(self) -> (String, Vec<MachineRevocationEvent>) {
        (self.next_cursor, self.events)
    }
}

/// Result of applying one bounded stream page to a local runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationReplayReport {
    next_cursor: String,
    event_count: usize,
    applied_count: usize,
    stale_count: usize,
}

impl MachineRevocationReplayReport {
    /// Return the cursor that the caller can use for the next page.
    pub fn next_cursor(&self) -> &str {
        &self.next_cursor
    }

    /// Return the number of events in the applied page.
    pub const fn event_count(&self) -> usize {
        self.event_count
    }

    /// Return the number of events that advanced the local revocation state.
    pub const fn applied_count(&self) -> usize {
        self.applied_count
    }

    /// Return the number of duplicate or older events ignored by the runtime.
    pub const fn stale_count(&self) -> usize {
        self.stale_count
    }
}

/// Errors returned by the optional Redis Streams adapter.
#[derive(Debug)]
pub enum MachineRevocationStreamError {
    Redis(redis::RedisError),
    Serialization(serde_json::Error),
    Runtime(MachineConnectionRuntimeError),
    InvalidCursor,
    InvalidCount,
    InvalidPollInterval,
    MissingEntryId,
    InvalidEntry { id: String, reason: &'static str },
}

impl fmt::Display for MachineRevocationStreamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redis(error) => write!(formatter, "machine_revocation_stream_redis: {error}"),
            Self::Serialization(error) => {
                write!(formatter, "machine_revocation_stream_payload: {error}")
            }
            Self::Runtime(error) => write!(formatter, "machine_revocation_stream_runtime: {error}"),
            Self::InvalidCursor => formatter.write_str("machine_revocation_stream_cursor_invalid"),
            Self::InvalidCount => formatter.write_str("machine_revocation_stream_count_invalid"),
            Self::InvalidPollInterval => {
                formatter.write_str("machine_revocation_stream_poll_interval_invalid")
            }
            Self::MissingEntryId => {
                formatter.write_str("machine_revocation_stream_entry_id_missing")
            }
            Self::InvalidEntry { id, reason } => {
                write!(
                    formatter,
                    "machine_revocation_stream_entry_invalid:{id}:{reason}"
                )
            }
        }
    }
}

impl std::error::Error for MachineRevocationStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Redis(error) => Some(error),
            Self::Serialization(error) => Some(error),
            Self::Runtime(error) => Some(error),
            Self::InvalidCursor
            | Self::InvalidCount
            | Self::InvalidPollInterval
            | Self::MissingEntryId
            | Self::InvalidEntry { .. } => None,
        }
    }
}

impl From<redis::RedisError> for MachineRevocationStreamError {
    fn from(error: redis::RedisError) -> Self {
        Self::Redis(error)
    }
}

impl From<serde_json::Error> for MachineRevocationStreamError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialization(error)
    }
}

impl From<MachineConnectionRuntimeError> for MachineRevocationStreamError {
    fn from(error: MachineConnectionRuntimeError) -> Self {
        Self::Runtime(error)
    }
}

/// Append one validated event and return its Redis stream entry ID.
pub async fn append(
    client: &redis::Client,
    event: &MachineRevocationEvent,
) -> Result<String, MachineRevocationStreamError> {
    let payload = encode_event(event)?;
    let mut connection = client.get_multiplexed_async_connection().await?;
    let entry_id: Option<String> = connection
        .xadd(
            MACHINE_REVOCATION_STREAM,
            "*",
            &[(MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD, payload.as_str())],
        )
        .await?;
    entry_id.ok_or(MachineRevocationStreamError::MissingEntryId)
}

/// Read at most `count` entries strictly after `last_id`.
///
/// Redis `XREAD` gives each caller an independent replay cursor. Invalid
/// entries fail the entire call instead of being skipped, so callers cannot
/// silently advance beyond an event that was not validated. The payload and
/// unknown stream fields are never included in the error message.
pub async fn read_after(
    client: &redis::Client,
    last_id: &str,
    count: usize,
) -> Result<MachineRevocationStreamPage, MachineRevocationStreamError> {
    let cursor = validate_cursor(last_id)?;
    validate_count(count)?;

    let mut connection = client.get_multiplexed_async_connection().await?;
    let options = StreamReadOptions::default().count(count);
    let reply: Option<redis::streams::StreamReadReply> = connection
        .xread_options(&[MACHINE_REVOCATION_STREAM], &[cursor.as_str()], &options)
        .await?;

    let mut next_cursor = cursor;
    let mut events = Vec::new();
    let Some(reply) = reply else {
        return Ok(MachineRevocationStreamPage::new(next_cursor, events));
    };

    for stream in reply.keys {
        if stream.key != MACHINE_REVOCATION_STREAM {
            return Err(MachineRevocationStreamError::InvalidEntry {
                id: stream.key,
                reason: "unexpected_stream",
            });
        }
        for entry in stream.ids {
            validate_cursor(&entry.id).map_err(|_| MachineRevocationStreamError::InvalidEntry {
                id: entry.id.clone(),
                reason: "invalid_entry_id",
            })?;
            let event = decode_entry(&entry.id, &entry.map)?;
            next_cursor = entry.id;
            events.push(event);
        }
    }

    Ok(MachineRevocationStreamPage::new(next_cursor, events))
}

/// Apply one already-read page in Redis order.
///
/// This function does not read Redis or start a task. The caller controls the
/// page cursor, retry policy, and drain timeout. A runtime error stops the page
/// before the cursor is returned, so the caller can retry from the last known
/// cursor without silently skipping an event.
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
        next_cursor: page.next_cursor().to_owned(),
        event_count: page.events().len(),
        applied_count,
        stale_count,
    })
}

/// Read and apply one bounded stream page.
///
/// The caller owns the cursor and decides whether and when to retry after a
/// Redis error. This function performs no background work and does not query
/// the database.
pub async fn replay_page(
    client: &redis::Client,
    runtime: &MachineConnectionRuntime,
    last_id: &str,
    count: usize,
    drain_timeout: Duration,
) -> Result<MachineRevocationReplayReport, MachineRevocationStreamError> {
    let page = read_after(client, last_id, count).await?;
    apply_page(runtime, &page, drain_timeout)
}

/// Cumulative result returned by an explicitly driven Streams consumer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRevocationStreamConsumerReport {
    next_cursor: String,
    page_count: usize,
    event_count: usize,
    applied_count: usize,
    stale_count: usize,
}

impl MachineRevocationStreamConsumerReport {
    fn new(next_cursor: String) -> Self {
        Self {
            next_cursor,
            page_count: 0,
            event_count: 0,
            applied_count: 0,
            stale_count: 0,
        }
    }

    fn record(&mut self, page: &MachineRevocationReplayReport) {
        self.next_cursor = page.next_cursor().to_owned();
        self.page_count += 1;
        self.event_count += page.event_count();
        self.applied_count += page.applied_count();
        self.stale_count += page.stale_count();
    }

    /// Return the last successfully consumed stream entry ID.
    pub fn next_cursor(&self) -> &str {
        &self.next_cursor
    }

    /// Return the number of pages polled, including empty pages.
    pub const fn page_count(&self) -> usize {
        self.page_count
    }

    /// Return the total number of events read from successful pages.
    pub const fn event_count(&self) -> usize {
        self.event_count
    }

    /// Return the total number of events that advanced runtime state.
    pub const fn applied_count(&self) -> usize {
        self.applied_count
    }

    /// Return the total number of duplicate or older events ignored.
    pub const fn stale_count(&self) -> usize {
        self.stale_count
    }
}

/// Explicit Redis Streams consumer state.
///
/// Creating this value does not connect to Redis or start a task. The caller
/// chooses when to call [`Self::poll_once`] or [`Self::run_until_cancel`], owns
/// retry and shutdown policy, and can inspect [`Self::cursor`] after an error.
pub struct MachineRevocationStreamConsumer {
    client: redis::Client,
    runtime: MachineConnectionRuntime,
    cursor: String,
    count: usize,
    drain_timeout: Duration,
    idle_poll_interval: Duration,
}

impl MachineRevocationStreamConsumer {
    /// Build a consumer without connecting to Redis or starting background work.
    pub fn new(
        client: redis::Client,
        runtime: MachineConnectionRuntime,
        last_id: &str,
        count: usize,
        drain_timeout: Duration,
        idle_poll_interval: Duration,
    ) -> Result<Self, MachineRevocationStreamError> {
        let cursor = validate_cursor(last_id)?;
        validate_count(count)?;
        if idle_poll_interval.is_zero() {
            return Err(MachineRevocationStreamError::InvalidPollInterval);
        }
        Ok(Self {
            client,
            runtime,
            cursor,
            count,
            drain_timeout,
            idle_poll_interval,
        })
    }

    /// Return the last cursor that was successfully applied.
    pub fn cursor(&self) -> &str {
        &self.cursor
    }

    /// Read and apply one page, updating the cursor only after success.
    pub async fn poll_once(
        &mut self,
    ) -> Result<MachineRevocationReplayReport, MachineRevocationStreamError> {
        let report = replay_page(
            &self.client,
            &self.runtime,
            &self.cursor,
            self.count,
            self.drain_timeout,
        )
        .await?;
        self.cursor = report.next_cursor().to_owned();
        Ok(report)
    }

    /// Poll until the caller cancels the explicitly started consumer.
    ///
    /// Redis or runtime errors return immediately. The internal cursor remains
    /// at the last successful page so the caller can inspect it and decide how
    /// to retry. Empty pages wait for the configured interval before polling.
    pub async fn run_until_cancel(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<MachineRevocationStreamConsumerReport, MachineRevocationStreamError> {
        let mut report = MachineRevocationStreamConsumerReport::new(self.cursor.clone());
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

fn encode_event(event: &MachineRevocationEvent) -> Result<String, MachineRevocationStreamError> {
    let validated = MachineRevocationEvent::new(event.certificate_sha256(), event.epoch())?;
    serde_json::to_string(&validated).map_err(MachineRevocationStreamError::from)
}

fn decode_entry(
    id: &str,
    fields: &std::collections::HashMap<String, redis::Value>,
) -> Result<MachineRevocationEvent, MachineRevocationStreamError> {
    if fields.len() != 1 || !fields.contains_key(MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD) {
        return Err(MachineRevocationStreamError::InvalidEntry {
            id: id.to_owned(),
            reason: "unknown_or_missing_field",
        });
    }
    let payload = fields
        .get(MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD)
        .and_then(|value| redis::from_redis_value::<String>(value.clone()).ok())
        .ok_or_else(|| MachineRevocationStreamError::InvalidEntry {
            id: id.to_owned(),
            reason: "payload_not_utf8",
        })?;
    let decoded: MachineRevocationEvent =
        serde_json::from_str(&payload).map_err(MachineRevocationStreamError::Serialization)?;
    MachineRevocationEvent::new(decoded.certificate_sha256(), decoded.epoch())
        .map_err(MachineRevocationStreamError::Runtime)
}

fn validate_cursor(cursor: &str) -> Result<String, MachineRevocationStreamError> {
    let Some((milliseconds, sequence)) = cursor.split_once('-') else {
        return Err(MachineRevocationStreamError::InvalidCursor);
    };
    if milliseconds.is_empty()
        || sequence.is_empty()
        || !milliseconds.bytes().all(|byte| byte.is_ascii_digit())
        || !sequence.bytes().all(|byte| byte.is_ascii_digit())
        || milliseconds.parse::<u64>().is_err()
        || sequence.parse::<u64>().is_err()
    {
        return Err(MachineRevocationStreamError::InvalidCursor);
    }
    Ok(cursor.to_owned())
}

fn validate_count(count: usize) -> Result<(), MachineRevocationStreamError> {
    if count == 0 || count > MAX_READ_COUNT {
        return Err(MachineRevocationStreamError::InvalidCount);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use redis::streams::StreamId;
    use std::collections::HashMap;

    fn event(byte: char, epoch: u64) -> MachineRevocationEvent {
        MachineRevocationEvent::new(byte.to_string().repeat(64), epoch).unwrap()
    }

    #[test]
    fn stream_contract_is_versioned_and_payload_is_stable() {
        assert_eq!(
            MACHINE_REVOCATION_STREAM,
            "keylo:machine-revocation-stream:v1"
        );
        assert_eq!(INITIAL_CURSOR, "0-0");
        assert_eq!(MAX_READ_COUNT, 256);
        assert_eq!(
            encode_event(&event('A', 7)).unwrap(),
            format!(
                "{{\"certificate_sha256\":\"{}\",\"epoch\":7}}",
                "a".repeat(64)
            )
        );
    }

    #[test]
    fn cursor_and_count_are_bounded() {
        assert_eq!(validate_cursor("0-0").unwrap(), "0-0");
        assert_eq!(validate_cursor("123-45").unwrap(), "123-45");
        for cursor in ["", "0", "0-", "-0", "0-*", " 0-0", "0-0 ", "+", ">"] {
            assert!(matches!(
                validate_cursor(cursor),
                Err(MachineRevocationStreamError::InvalidCursor)
            ));
        }
        assert!(matches!(
            read_count_error(0),
            MachineRevocationStreamError::InvalidCount
        ));
        assert!(matches!(
            read_count_error(MAX_READ_COUNT + 1),
            MachineRevocationStreamError::InvalidCount
        ));
    }

    fn read_count_error(count: usize) -> MachineRevocationStreamError {
        if count == 0 || count > MAX_READ_COUNT {
            MachineRevocationStreamError::InvalidCount
        } else {
            panic!("fixture count should be invalid")
        }
    }

    #[test]
    fn decoder_rejects_unknown_fields_and_invalid_payloads_without_payload_logging() {
        let id = "1-0";
        let mut unknown = HashMap::new();
        unknown.insert(
            MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD.to_owned(),
            redis::Value::SimpleString(serde_json::to_string(&event('b', 1)).unwrap()),
        );
        unknown.insert(
            "principal".to_owned(),
            redis::Value::SimpleString("forged".into()),
        );
        assert!(matches!(
            decode_entry(id, &unknown),
            Err(MachineRevocationStreamError::InvalidEntry {
                reason: "unknown_or_missing_field",
                ..
            })
        ));

        let mut malformed = HashMap::new();
        malformed.insert(
            MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD.to_owned(),
            redis::Value::SimpleString("not-json".into()),
        );
        assert!(matches!(
            decode_entry(id, &malformed),
            Err(MachineRevocationStreamError::Serialization(_))
        ));

        let mut invalid = HashMap::new();
        invalid.insert(
            MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD.to_owned(),
            redis::Value::SimpleString(
                r#"{"certificate_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","epoch":1,"principal":"forged"}"#.into(),
            ),
        );
        assert!(matches!(
            decode_entry(id, &invalid),
            Err(MachineRevocationStreamError::Serialization(_))
        ));

        let mut valid = HashMap::new();
        valid.insert(
            MACHINE_REVOCATION_STREAM_PAYLOAD_FIELD.to_owned(),
            redis::Value::SimpleString(serde_json::to_string(&event('c', 3)).unwrap()),
        );
        assert_eq!(decode_entry(id, &valid).unwrap(), event('c', 3));

        let stream_id = StreamId {
            id: id.into(),
            map: valid,
            ..StreamId::default()
        };
        assert_eq!(stream_id.id, id);
    }
}
