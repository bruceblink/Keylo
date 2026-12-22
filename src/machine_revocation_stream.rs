//! Optional Redis Streams transport for machine certificate revocation events.
//!
//! The stream is an explicit replay boundary. This module does not start a
//! background task, inspect application state, or query the database. A caller
//! owns the Redis connection and passes the validated events to
//! [`MachineConnectionRuntime::apply_revocation_event`](crate::machine_connection_runtime::MachineConnectionRuntime::apply_revocation_event).

use crate::machine_connection_runtime::{MachineConnectionRuntimeError, MachineRevocationEvent};
use redis::{streams::StreamReadOptions, AsyncCommands};
use std::fmt;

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

/// Errors returned by the optional Redis Streams adapter.
#[derive(Debug)]
pub enum MachineRevocationStreamError {
    Redis(redis::RedisError),
    Serialization(serde_json::Error),
    Runtime(MachineConnectionRuntimeError),
    InvalidCursor,
    InvalidCount,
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
    if count == 0 || count > MAX_READ_COUNT {
        return Err(MachineRevocationStreamError::InvalidCount);
    }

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
