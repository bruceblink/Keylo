//! Optional Redis transport for machine certificate revocation events.
//!
//! This module only transports the validated, transport-neutral
//! [`MachineRevocationEvent`]. It does not start a Redis task, query the
//! database, inspect HTTP headers, or derive a Principal. Callers must provide
//! an authenticated Redis client and explicitly own the subscription task's
//! lifecycle.

use crate::machine_connection_runtime::{
    MachineConnectionRuntime, MachineConnectionRuntimeError, MachineRevocationEvent,
};
use futures_util::StreamExt;
use redis::AsyncCommands;
use std::{fmt, time::Duration};
use tokio_util::sync::CancellationToken;

/// Versioned Redis Pub/Sub channel for machine certificate revocation events.
pub const MACHINE_REVOCATION_CHANNEL: &str = "keylo:machine-revocation:v1";

/// Default bounded drain period used by [`subscribe_and_apply`].
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned by the optional Redis transport adapter.
#[derive(Debug)]
pub enum MachineRevocationBusError {
    Redis(redis::RedisError),
    Serialization(serde_json::Error),
    Runtime(MachineConnectionRuntimeError),
    StreamClosed,
}

impl fmt::Display for MachineRevocationBusError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redis(error) => write!(formatter, "machine_revocation_redis: {error}"),
            Self::Serialization(error) => {
                write!(formatter, "machine_revocation_payload: {error}")
            }
            Self::Runtime(error) => write!(formatter, "machine_revocation_runtime: {error}"),
            Self::StreamClosed => formatter.write_str("machine_revocation_redis_stream_closed"),
        }
    }
}

impl std::error::Error for MachineRevocationBusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Redis(error) => Some(error),
            Self::Serialization(error) => Some(error),
            Self::Runtime(error) => Some(error),
            Self::StreamClosed => None,
        }
    }
}

impl From<redis::RedisError> for MachineRevocationBusError {
    fn from(error: redis::RedisError) -> Self {
        Self::Redis(error)
    }
}

impl From<serde_json::Error> for MachineRevocationBusError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialization(error)
    }
}

impl From<MachineConnectionRuntimeError> for MachineRevocationBusError {
    fn from(error: MachineConnectionRuntimeError) -> Self {
        Self::Runtime(error)
    }
}

/// Encode one event using the stable two-field JSON representation.
pub fn encode_event(event: &MachineRevocationEvent) -> Result<String, MachineRevocationBusError> {
    // Reconstruct through the validating constructor so a value obtained from
    // an untrusted deserializer cannot be published without validation.
    let validated = MachineRevocationEvent::new(event.certificate_sha256(), event.epoch())
        .map_err(MachineRevocationBusError::Runtime)?;
    serde_json::to_string(&validated).map_err(MachineRevocationBusError::Serialization)
}

/// Decode and validate one event payload received from Redis.
pub fn decode_event(payload: &[u8]) -> Result<MachineRevocationEvent, MachineRevocationBusError> {
    let decoded: MachineRevocationEvent =
        serde_json::from_slice(payload).map_err(MachineRevocationBusError::Serialization)?;
    MachineRevocationEvent::new(decoded.certificate_sha256(), decoded.epoch())
        .map_err(MachineRevocationBusError::Runtime)
}

/// Publish one validated event and return Redis's subscriber count.
pub async fn publish(
    client: &redis::Client,
    event: &MachineRevocationEvent,
) -> Result<usize, MachineRevocationBusError> {
    let payload = encode_event(event)?;
    let mut connection = client.get_multiplexed_async_connection().await?;
    let subscribers: usize = connection
        .publish(MACHINE_REVOCATION_CHANNEL, payload)
        .await?;
    Ok(subscribers)
}

/// Subscribe to the versioned channel until cancellation and apply valid events.
///
/// A malformed JSON payload or an event that fails validation is logged with its
/// byte length and skipped. The payload itself is never logged. Redis connection,
/// subscription, stream, and runtime errors return `Err`, so callers cannot treat
/// a broken transport as a successful revocation path. `CancellationToken` is
/// checked before connecting and while waiting for each message; cancellation
/// returns `Ok(())` after dropping the Pub/Sub connection.
pub async fn subscribe_and_apply(
    client: &redis::Client,
    runtime: &MachineConnectionRuntime,
    shutdown: CancellationToken,
) -> Result<(), MachineRevocationBusError> {
    subscribe_and_apply_with_timeout(client, runtime, shutdown, DEFAULT_DRAIN_TIMEOUT).await
}

/// Variant of [`subscribe_and_apply`] with an explicit request drain timeout.
pub async fn subscribe_and_apply_with_timeout(
    client: &redis::Client,
    runtime: &MachineConnectionRuntime,
    shutdown: CancellationToken,
    drain_timeout: Duration,
) -> Result<(), MachineRevocationBusError> {
    if shutdown.is_cancelled() {
        return Ok(());
    }

    let mut pubsub = client.get_async_pubsub().await?;
    pubsub.subscribe(MACHINE_REVOCATION_CHANNEL).await?;
    let mut messages = pubsub.on_message();

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            message = messages.next() => {
                let message = message.ok_or(MachineRevocationBusError::StreamClosed)?;
                let payload = message.get_payload::<Vec<u8>>()?;
                let payload_length = payload.len();
                let event = match decode_event(&payload) {
                    Ok(event) => event,
                    Err(error) => {
                        tracing::warn!(
                            channel = MACHINE_REVOCATION_CHANNEL,
                            payload_length,
                            error = %error,
                            "Ignoring invalid machine revocation event"
                        );
                        continue;
                    }
                };
                runtime.apply_revocation_event(&event, drain_timeout)?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_is_versioned_and_payload_is_stable() {
        assert_eq!(MACHINE_REVOCATION_CHANNEL, "keylo:machine-revocation:v1");
        let event = MachineRevocationEvent::new("AB".repeat(32), 7).unwrap();
        assert_eq!(
            encode_event(&event).unwrap(),
            format!(
                "{{\"certificate_sha256\":\"{}\",\"epoch\":7}}",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn decoder_validates_payload_and_rejects_unknown_or_invalid_values() {
        let event = decode_event(
            format!(
                "{{\"certificate_sha256\":\"{}\",\"epoch\":5}}",
                "cd".repeat(32)
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(event.certificate_sha256(), "cd".repeat(32));
        assert_eq!(event.epoch(), 5);

        assert!(matches!(
            decode_event(br#"{"certificate_sha256":"not-a-digest","epoch":5}"#),
            Err(MachineRevocationBusError::Runtime(
                MachineConnectionRuntimeError::InvalidEventCertificate
            ))
        ));
        assert!(matches!(
            decode_event(br#"{"certificate_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","epoch":0}"#),
            Err(MachineRevocationBusError::Runtime(
                MachineConnectionRuntimeError::InvalidEventEpoch
            ))
        ));
        assert!(matches!(
            decode_event(br#"{"certificate_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","epoch":1,"principal":"forged"}"#),
            Err(MachineRevocationBusError::Serialization(_))
        ));
    }
}
