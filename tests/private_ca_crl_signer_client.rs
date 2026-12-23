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
    private_ca_crl_artifact::CrlArtifactMetadata,
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_signer_client::{PrivateCaCrlSignerClient, PrivateCaCrlSignerClientError},
    private_ca_crl_signer_ipc::{
        bind_private_socket, CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponder,
        CrlSignerIpcResponse,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/kcrlc-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("private CRL IPC directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private CRL IPC directory must be owner-only");
    let socket = root.join("signer.sock");
    (root, socket)
}

fn request() -> CrlSignerIpcRequest {
    CrlSignerIpcRequest::new("example.test", "ab".repeat(32), 1, vec!["01".to_owned()])
        .expect("test request must validate")
}

fn current_uid() -> u32 {
    // The client check compares the OS-provided effective UID with the peer
    // credentials returned by the Unix socket API.
    unsafe { libc::geteuid() }
}

fn response() -> CrlSignerIpcResponse {
    let signer_result = CrlSignerResult::new(
        &"cd".repeat(32),
        &"ab".repeat(32),
        &"ef".repeat(32),
        1,
        CrlArtifactMetadata {
            issuer: "example.test issuer".to_owned(),
            this_update: 1,
            next_update: Some(2),
        },
    )
    .expect("test signer result must validate");
    CrlSignerIpcResponse::new(vec![1, 2, 3], vec![4, 5, 6], signer_result)
        .expect("test response must validate")
}

#[derive(Clone)]
struct StaticResponder(CrlSignerIpcResponse);

impl CrlSignerIpcResponder for StaticResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn client_round_trips_through_private_crl_signer_socket() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        keylo::private_ca_crl_signer_ipc::serve_one(
            &server_listener,
            Arc::new(StaticResponder(response())),
        )
        .await
    });

    let expected = response();
    let result = PrivateCaCrlSignerClient::new(socket.clone(), Duration::from_secs(1))
        .sign(&request())
        .await
        .expect("client request must succeed");
    assert_eq!(result, expected);
    server
        .await
        .expect("server task must join")
        .expect("server request must succeed");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL IPC directory must be removable");
}

#[tokio::test]
async fn missing_socket_is_a_retryable_connect_error() {
    let (root, socket) = socket_path();
    let error = PrivateCaCrlSignerClient::new(socket, Duration::from_secs(1))
        .sign(&request())
        .await
        .expect_err("missing socket must fail to connect");
    assert!(matches!(error, PrivateCaCrlSignerClientError::Connect(_)));
    assert_eq!(error.code(), "private_ca_crl_signer_client_connect");
    assert!(error.is_retryable());
    fs::remove_dir(root).expect("private CRL IPC directory must be removable");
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

        let payload = br#"{"crl_der_base64":"AQ==","issuer_der_base64":"Ag==","artifact_sha256":"bad","snapshot_sha256":"abababababababababababababababababababababababababababababababab","issuer_certificate_sha256":"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef","snapshot_entry_count":1,"issuer":"example.test issuer","this_update":1,"next_update":2}"#;
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .expect("test server must write result header");
        stream
            .write_all(payload)
            .await
            .expect("test server must write result payload");
    });

    let error = PrivateCaCrlSignerClient::new(socket.clone(), Duration::from_secs(1))
        .sign(&request())
        .await
        .expect_err("invalid signer result must fail closed");
    assert!(matches!(
        error,
        PrivateCaCrlSignerClientError::InvalidResult(_)
    ));
    assert_eq!(error.code(), "private_ca_crl_signer_client_result_invalid");
    assert!(!error.is_retryable());
    server.await.expect("test server task must join");
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL IPC directory must be removable");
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

    let error = PrivateCaCrlSignerClient::new(socket.clone(), Duration::from_millis(50))
        .sign(&request())
        .await
        .expect_err("unresponsive signer must time out");
    assert!(matches!(error, PrivateCaCrlSignerClientError::Timeout));
    assert_eq!(error.code(), "private_ca_crl_signer_client_timeout");
    assert!(error.is_retryable());
    server.await.expect("test server task must join");
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL IPC directory must be removable");
}

#[tokio::test]
async fn configured_peer_uid_accepts_current_euid() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        keylo::private_ca_crl_signer_ipc::serve_one(
            &server_listener,
            Arc::new(StaticResponder(response())),
        )
        .await
    });

    let result = PrivateCaCrlSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        current_uid(),
    )
    .sign(&request())
    .await
    .expect("current peer UID must be accepted");
    assert_eq!(result, response());
    server
        .await
        .expect("server task must join")
        .expect("server request must succeed");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL IPC directory must be removable");
}

#[tokio::test]
async fn peer_uid_mismatch_is_permanent_and_does_not_retry() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        keylo::private_ca_crl_signer_ipc::serve_one(
            &server_listener,
            Arc::new(StaticResponder(response())),
        )
        .await
    });

    let wrong_uid = current_uid().wrapping_add(1);
    let error = PrivateCaCrlSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        wrong_uid,
    )
    .sign(&request())
    .await
    .expect_err("wrong peer UID must fail closed");
    assert!(matches!(error, PrivateCaCrlSignerClientError::Protocol(_)));
    assert_eq!(error.code(), "private_ca_crl_signer_client_protocol");
    assert!(!error.is_retryable());
    let server_error = server.await.expect("server task must join");
    assert!(server_error.is_err(), "no request must reach the responder");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL IPC directory must be removable");
}
