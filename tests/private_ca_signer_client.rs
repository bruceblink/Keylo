#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use keylo::{
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner},
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
    private_ca_signer_ipc::{bind_private_socket, serve_one},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    time::timeout,
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/klo-sc-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("private IPC directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private IPC directory must be owner-only");
    let socket = root.join("signer.sock");
    (root, socket)
}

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

fn current_uid() -> u32 {
    // The client check compares the OS-provided effective UID with the peer
    // credentials returned by the Unix socket API.
    unsafe { libc::geteuid() }
}

#[tokio::test]
async fn client_round_trips_through_private_signer_socket() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let signer = Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer validates"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move { serve_one(&server_listener, signer).await });

    let request = request();
    let client = PrivateCaSignerClient::new(socket.clone(), Duration::from_secs(1));
    let result = client
        .sign(&request)
        .await
        .expect("client request must succeed");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer validates")
        .sign(&request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    server
        .await
        .expect("server task must join")
        .expect("server request must succeed");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn missing_socket_is_a_retryable_connect_error() {
    let (root, socket) = socket_path();
    let client = PrivateCaSignerClient::new(socket.clone(), Duration::from_secs(1));

    let error = client
        .sign(&request())
        .await
        .expect_err("missing socket must fail to connect");
    assert_eq!(error.code(), "private_ca_signer_client_connect");
    assert!(error.is_retryable());

    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn invalid_result_is_a_permanent_client_error() {
    let (root, socket) = socket_path();
    let listener = bind_private_socket(&socket).expect("private socket must bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("test server must accept");
        let mut header = [0_u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .expect("test server must read request header");
        let request_length = u32::from_be_bytes(header) as usize;
        let mut request_payload = vec![0_u8; request_length];
        stream
            .read_exact(&mut request_payload)
            .await
            .expect("test server must read request payload");

        let payload = br#"{"serial_number":"serial-1","certificate_sha256":"bad"}"#;
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .expect("test server must write result header");
        stream
            .write_all(payload)
            .await
            .expect("test server must write result payload");
    });

    let error = PrivateCaSignerClient::new(socket.clone(), Duration::from_secs(1))
        .sign(&request())
        .await
        .expect_err("invalid signer result must fail closed");
    assert!(matches!(
        error,
        PrivateCaSignerClientError::InvalidResult(_)
    ));
    assert_eq!(error.code(), "private_ca_signer_client_result_invalid");
    assert!(!error.is_retryable());
    server.await.expect("test server task must join");
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn truncated_signer_response_is_a_retryable_read_error() {
    let (root, socket) = socket_path();
    let listener = UnixListener::bind(&socket).expect("private socket must bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("test server must accept");
        let mut header = [0_u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .expect("test server must read request header");
        let request_length = u32::from_be_bytes(header) as usize;
        let mut request_payload = vec![0_u8; request_length];
        stream
            .read_exact(&mut request_payload)
            .await
            .expect("test server must read request payload");

        let payload = b"bad";
        stream
            .write_all(&(8_u32).to_be_bytes())
            .await
            .expect("test server must write result header");
        stream
            .write_all(payload)
            .await
            .expect("test server must write truncated result payload");
    });

    let error = PrivateCaSignerClient::new(socket.clone(), Duration::from_secs(1))
        .sign(&request())
        .await
        .expect_err("truncated signer result must fail with a read error");
    assert_eq!(error.code(), "private_ca_signer_client_read");
    assert!(error.is_retryable());
    server.await.expect("test server task must join");
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn unresponsive_socket_is_a_retryable_timeout_error() {
    let (root, socket) = socket_path();
    let listener = bind_private_socket(&socket).expect("private socket must bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("test server must accept before its guard timeout")
            .expect("test server accept must succeed");
        let mut request_bytes = Vec::new();
        stream
            .read_to_end(&mut request_bytes)
            .await
            .expect("test server must observe client timeout closing the stream");
    });

    let error = PrivateCaSignerClient::new(socket.clone(), Duration::from_millis(50))
        .sign(&request())
        .await
        .expect_err("unresponsive signer must time out");
    assert!(matches!(error, PrivateCaSignerClientError::Timeout));
    assert_eq!(error.code(), "private_ca_signer_client_timeout");
    assert!(error.is_retryable());
    server.await.expect("test server task must join");
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn configured_peer_uid_accepts_current_euid() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_one(
            &server_listener,
            Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer validates")),
        )
        .await
    });

    let result = PrivateCaSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        current_uid(),
    )
    .sign(&request())
    .await
    .expect("current peer UID must be accepted");
    assert_eq!(result.serial_number().len(), 64);
    server
        .await
        .expect("server task must join")
        .expect("server request must succeed");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn peer_uid_mismatch_is_permanent_and_does_not_retry() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_one(
            &server_listener,
            Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer validates")),
        )
        .await
    });

    let wrong_uid = current_uid().wrapping_add(1);
    let error =
        PrivateCaSignerClient::new_with_peer_uid(socket.clone(), Duration::from_secs(1), wrong_uid)
            .sign(&request())
            .await
            .expect_err("wrong peer UID must fail closed");
    assert!(matches!(error, PrivateCaSignerClientError::Protocol(_)));
    assert_eq!(error.code(), "private_ca_signer_client_protocol");
    assert!(!error.is_retryable());
    let server_error = server.await.expect("server task must join");
    assert!(server_error.is_err(), "no request must reach the signer");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}
