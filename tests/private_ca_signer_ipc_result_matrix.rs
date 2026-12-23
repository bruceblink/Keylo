#![cfg(unix)]

//! Fail-closed acceptance for malformed signer result frames.
//!
//! The remote result is untrusted input. A malformed result closes only that
//! stream, and a later connection can still exchange a valid result.

use keylo::{
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner},
    private_ca_signer_ipc::{sign_once, CertificateSignResultWire, MAX_FRAME_BYTES},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn request() -> CertificateSignRequest {
    CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        "order-1",
        "spiffe://example.test/workload/a",
        DIGEST,
    )
    .expect("test request must validate")
}

fn socket_path(label: &str) -> PathBuf {
    let _ = label;
    let counter = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("klo-signer-{counter}.sock"))
}

async fn read_request(stream: &mut UnixStream) {
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .expect("server must read request length");
    let length = u32::from_be_bytes(header) as usize;
    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .await
        .expect("server must read request payload");
}

async fn write_response(stream: &mut UnixStream, declared_length: u32, payload: &[u8]) {
    stream
        .write_all(&declared_length.to_be_bytes())
        .await
        .expect("server must write result length");
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .await
            .expect("server must write result payload");
    }
}

async fn assert_bad_result(
    label: &str,
    declared_length: u32,
    payload: &'static [u8],
    expected_error: &str,
) {
    let path = socket_path(label);
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("server must accept");
        read_request(&mut stream).await;
        write_response(&mut stream, declared_length, payload).await;
    });
    let error = sign_once(&path, &request())
        .await
        .expect_err("malformed result must fail closed");
    assert_eq!(error.to_string(), expected_error);
    server.await.expect("server task must join");
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn unknown_result_field_is_rejected() {
    let payload = br#"{"serial_number":"serial-1","certificate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","unexpected":true}"#;
    assert_bad_result(
        "unknown-field",
        u32::try_from(payload.len()).expect("payload length must fit u32"),
        payload,
        "private_ca_signer_ipc_decode",
    )
    .await;
}

#[tokio::test]
async fn truncated_result_frame_is_rejected() {
    assert_bad_result("truncated", 8, b"bad", "private_ca_signer_ipc_read").await;
}

#[tokio::test]
async fn zero_length_result_frame_is_rejected() {
    assert_bad_result(
        "zero-length",
        0,
        &[],
        "private_ca_signer_ipc_frame_length_invalid",
    )
    .await;
}

#[tokio::test]
async fn oversized_result_frame_is_rejected() {
    let declared_length =
        u32::try_from(MAX_FRAME_BYTES + 1).expect("oversized length must fit u32");
    assert_bad_result(
        "oversized",
        declared_length,
        &[],
        "private_ca_signer_ipc_frame_too_large",
    )
    .await;
}

#[tokio::test]
async fn malformed_result_does_not_poison_next_connection() {
    let path = socket_path("recovery");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer must validate")
        .sign(&request())
        .expect("synthetic result must build");
    let valid_payload = serde_json::to_vec(&CertificateSignResultWire::from_result(&expected))
        .expect("valid result must encode");
    let server = tokio::spawn(async move {
        let bad_payload =
            br#"{"serial_number":"serial-1","certificate_sha256":"bad","unexpected":true}"#;
        let (mut first, _) = listener.accept().await.expect("server must accept first");
        read_request(&mut first).await;
        write_response(
            &mut first,
            u32::try_from(bad_payload.len()).expect("bad payload length must fit u32"),
            bad_payload,
        )
        .await;
        let (mut second, _) = listener.accept().await.expect("server must accept second");
        read_request(&mut second).await;
        write_response(
            &mut second,
            u32::try_from(valid_payload.len()).expect("valid payload length must fit u32"),
            &valid_payload,
        )
        .await;
    });

    let first_error = sign_once(&path, &request())
        .await
        .expect_err("first malformed result must fail closed");
    assert_eq!(first_error.to_string(), "private_ca_signer_ipc_decode");
    let second = sign_once(&path, &request())
        .await
        .expect("next connection must remain usable");
    assert_eq!(second, expected);
    server.await.expect("server task must join");
    let _ = std::fs::remove_file(path);
}
