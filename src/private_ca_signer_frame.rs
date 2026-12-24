//! Shared length-delimited framing for the generic and ACME signer wires.

use serde::{de::DeserializeOwned, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::private_ca_signer_ipc::SignerIpcError;

pub(crate) const DEFAULT_SIGNER_FRAME_BYTES: usize = 16 * 1024;

pub(crate) async fn read_json_frame<T>(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<T, SignerIpcError>
where
    T: DeserializeOwned,
{
    let payload = read_frame(stream).await?;
    serde_json::from_slice(&payload).map_err(SignerIpcError::Decode)
}

pub(crate) async fn write_json_frame<T>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> Result<(), SignerIpcError>
where
    T: Serialize,
{
    let payload = serde_json::to_vec(value).map_err(SignerIpcError::Encode)?;
    write_frame(stream, &payload).await
}

pub(crate) async fn read_frame(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<Vec<u8>, SignerIpcError> {
    read_frame_with_limit(stream, DEFAULT_SIGNER_FRAME_BYTES).await
}

pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> Result<(), SignerIpcError> {
    write_frame_with_limit(stream, payload, DEFAULT_SIGNER_FRAME_BYTES).await
}

pub(crate) async fn read_json_frame_with_limit<T>(
    stream: &mut (impl AsyncRead + Unpin),
    max_bytes: usize,
) -> Result<T, SignerIpcError>
where
    T: DeserializeOwned,
{
    let payload = read_frame_with_limit(stream, max_bytes).await?;
    serde_json::from_slice(&payload).map_err(SignerIpcError::Decode)
}

pub(crate) async fn write_json_frame_with_limit<T>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
    max_bytes: usize,
) -> Result<(), SignerIpcError>
where
    T: Serialize,
{
    let payload = serde_json::to_vec(value).map_err(SignerIpcError::Encode)?;
    write_frame_with_limit(stream, &payload, max_bytes).await
}

pub(crate) async fn read_frame_with_limit(
    stream: &mut (impl AsyncRead + Unpin),
    max_bytes: usize,
) -> Result<Vec<u8>, SignerIpcError> {
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(SignerIpcError::Read)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(SignerIpcError::FrameLengthInvalid);
    }
    if length > max_bytes {
        return Err(SignerIpcError::FrameTooLarge);
    }

    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(SignerIpcError::Read)?;
    Ok(payload)
}

pub(crate) async fn write_frame_with_limit(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), SignerIpcError> {
    if payload.is_empty() {
        return Err(SignerIpcError::FrameLengthInvalid);
    }
    if payload.len() > max_bytes {
        return Err(SignerIpcError::FrameTooLarge);
    }
    let length = u32::try_from(payload.len()).expect("signer frame limit fits in u32");
    stream
        .write_all(&length.to_be_bytes())
        .await
        .map_err(SignerIpcError::Write)?;
    stream
        .write_all(payload)
        .await
        .map_err(SignerIpcError::Write)
}
