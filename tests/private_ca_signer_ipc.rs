#![cfg(unix)]

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use keylo::{
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner, SignerBoundaryError},
    private_ca_signer_ipc::{
        serve_one, serve_one_for_user, serve_one_for_users, serve_one_with_timeout,
        serve_until_shutdown, sign_once, sign_once_with_timeout, SignerIpcError, MAX_FRAME_BYTES,
    },
    private_ca_signer_service::serve_until_shutdown_for_users,
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::watch,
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
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    let counter = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!(
        "/tmp/keylo-signer-{label}-{}-{timestamp}-{counter}.sock",
        std::process::id()
    ))
}

fn signer() -> Arc<dyn RestrictedCertificateSigner> {
    Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer must validate"))
}

fn current_uid() -> u32 {
    // The test only compares the OS-provided effective UID with the peer
    // credentials returned by the Unix socket API.
    unsafe { libc::geteuid() }
}

#[tokio::test]
async fn sign_once_round_trips_metadata_only_result() {
    let path = socket_path("round-trip");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one(&listener, signer).await }
    });

    let request = request();
    let result = sign_once(&path, &request)
        .await
        .expect("signer IPC must return metadata");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer must validate")
        .sign(&request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_rejects_invalid_request_after_json_decode() {
    let path = socket_path("invalid-request");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one(&listener, signer).await }
    });

    let mut stream = UnixStream::connect(&path)
        .await
        .expect("client must connect to test socket");
    let payload = br#"{"trust_domain":"","profile_id":"profile","order_id":"order","subject":"subject","public_key_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .expect("request length must write");
    stream
        .write_all(payload)
        .await
        .expect("request payload must write");
    drop(stream);

    let error = server
        .await
        .expect("server task must join")
        .expect_err("invalid request must fail closed");
    assert!(matches!(
        error,
        SignerIpcError::InvalidRequest(SignerBoundaryError::InvalidField("trust_domain"))
    ));
    assert_eq!(
        error.to_string(),
        "private_ca_signer_ipc_request_invalid:private_ca_signer_field_invalid:trust_domain"
    );
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_rejects_frames_over_maximum_before_allocating_payload() {
    let path = socket_path("oversized");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one(&listener, signer).await }
    });

    let mut stream = UnixStream::connect(&path)
        .await
        .expect("client must connect to test socket");
    let length = u32::try_from(MAX_FRAME_BYTES + 1).expect("test frame length must fit u32");
    stream
        .write_all(&length.to_be_bytes())
        .await
        .expect("oversized frame header must write");
    drop(stream);

    let error = server
        .await
        .expect("server task must join")
        .expect_err("oversized frame must fail closed");
    assert!(matches!(error, SignerIpcError::FrameTooLarge));
    assert_eq!(error.to_string(), "private_ca_signer_ipc_frame_too_large");
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_rejects_zero_length_frames_with_stable_error() {
    let path = socket_path("zero-length");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one(&listener, signer).await }
    });

    let mut stream = UnixStream::connect(&path)
        .await
        .expect("client must connect to test socket");
    stream
        .write_all(&0_u32.to_be_bytes())
        .await
        .expect("zero frame header must write");
    drop(stream);

    let error = server
        .await
        .expect("server task must join")
        .expect_err("zero-length frame must fail closed");
    assert!(matches!(error, SignerIpcError::FrameLengthInvalid));
    assert_eq!(
        error.to_string(),
        "private_ca_signer_ipc_frame_length_invalid"
    );
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn client_revalidates_result_metadata_from_remote_process() {
    let path = socket_path("invalid-result");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("test server must accept");
        let mut header = [0_u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut header)
            .await
            .expect("test server must read request header");
        let length = u32::from_be_bytes(header) as usize;
        let mut request_payload = vec![0_u8; length];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut request_payload)
            .await
            .expect("test server must read request payload");

        let payload = br#"{"serial_number":"serial-1","certificate_sha256":"bad"}"#;
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .expect("test result length must write");
        stream
            .write_all(payload)
            .await
            .expect("test result payload must write");
    });

    let error = sign_once(&path, &request())
        .await
        .expect_err("invalid remote result must fail closed");
    assert!(matches!(
        error,
        SignerIpcError::InvalidResult(SignerBoundaryError::InvalidDigest)
    ));
    assert_eq!(
        error.to_string(),
        "private_ca_signer_ipc_result_invalid:private_ca_signer_digest_invalid"
    );
    server.await.expect("test server task must join");
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_timeout_is_stable_and_listener_can_serve_afterward() {
    let path = socket_path("server-timeout");
    let listener = UnixListener::bind(&path).expect("socket must bind");

    let timeout_error = serve_one_with_timeout(&listener, signer(), Duration::from_millis(10))
        .await
        .expect_err("accept without a client must time out");
    assert!(matches!(timeout_error, SignerIpcError::Timeout));
    assert_eq!(timeout_error.to_string(), "private_ca_signer_ipc_timeout");

    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one(&listener, signer).await }
    });
    let result = sign_once(&path, &request())
        .await
        .expect("listener must remain usable after timeout");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer must validate")
        .sign(&request())
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_read_timeout_returns_stable_error() {
    let path = socket_path("server-read-timeout");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one_with_timeout(&listener, signer, Duration::from_millis(50)).await }
    });
    let stream = UnixStream::connect(&path)
        .await
        .expect("client must connect without sending a frame");
    let error = server
        .await
        .expect("server task must join")
        .expect_err("server read without a frame must time out");
    assert!(matches!(error, SignerIpcError::Timeout));
    assert_eq!(error.to_string(), "private_ca_signer_ipc_timeout");
    drop(stream);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn client_timeout_closes_unresponsive_stream() {
    let path = socket_path("client-timeout");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("server must accept client");
        let mut request_bytes = Vec::new();
        stream
            .read_to_end(&mut request_bytes)
            .await
            .expect("server must observe client close");
    });

    let error = sign_once_with_timeout(&path, &request(), Duration::from_millis(10))
        .await
        .expect_err("unresponsive server must time out");
    assert!(matches!(error, SignerIpcError::Timeout));
    assert_eq!(error.to_string(), "private_ca_signer_ipc_timeout");
    server.await.expect("server task must join");
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn client_timeout_api_preserves_normal_round_trip() {
    let path = socket_path("client-timeout-round-trip");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        async move { serve_one(&listener, signer).await }
    });

    let request = request();
    let result = sign_once_with_timeout(&path, &request, Duration::from_secs(1))
        .await
        .expect("normal response must complete before timeout");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer must validate")
        .sign(&request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn service_loop_handles_multiple_requests_and_shutdown() {
    let path = socket_path("service-loop");
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_listener = Arc::clone(&listener);
    let server =
        tokio::spawn(
            async move { serve_until_shutdown(&server_listener, signer(), shutdown_rx).await },
        );

    let request = request();
    let first = sign_once(&path, &request)
        .await
        .expect("first request must succeed");
    let second = sign_once(&path, &request)
        .await
        .expect("second request must succeed");
    assert_eq!(first, second);

    shutdown_tx
        .send(true)
        .expect("shutdown receiver must exist");
    assert!(server.await.expect("service task must join").is_ok());
    drop(listener);
    std::fs::remove_file(&path).expect("socket path must be removable after shutdown");
    assert!(sign_once(&path, &request).await.is_err());
}

#[tokio::test]
async fn service_loop_isolates_bad_request_and_keeps_serving() {
    let path = socket_path("service-loop-invalid");
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_listener = Arc::clone(&listener);
    let server =
        tokio::spawn(
            async move { serve_until_shutdown(&server_listener, signer(), shutdown_rx).await },
        );

    let mut invalid_stream = UnixStream::connect(&path)
        .await
        .expect("invalid client must connect");
    let payload = br#"{"trust_domain":""}"#;
    invalid_stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .expect("invalid frame length must write");
    invalid_stream
        .write_all(payload)
        .await
        .expect("invalid frame payload must write");
    drop(invalid_stream);

    let result = sign_once(&path, &request())
        .await
        .expect("a bad request must not stop the service loop");
    assert_eq!(result, signer().sign(&request()).expect("signer result"));

    shutdown_tx
        .send(true)
        .expect("shutdown receiver must exist");
    assert!(server.await.expect("service task must join").is_ok());
    drop(listener);
    std::fs::remove_file(path).expect("socket path must be removable after shutdown");
}

#[tokio::test]
async fn allowlist_service_loop_handles_current_uid_and_shutdown() {
    let path = socket_path("service-loop-allowlist");
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_until_shutdown_for_users(&server_listener, &[current_uid()], signer(), shutdown_rx)
            .await
    });

    let result = sign_once(&path, &request())
        .await
        .expect("current UID must be accepted by the service loop");
    assert_eq!(result, signer().sign(&request()).expect("signer result"));
    shutdown_tx
        .send(true)
        .expect("shutdown receiver must exist");
    assert!(server.await.expect("service task must join").is_ok());
    drop(listener);
    std::fs::remove_file(path).expect("socket path must be removable after shutdown");
}

#[tokio::test]
async fn allowlist_service_loop_rejects_wrong_uid_and_keeps_serving() {
    let path = socket_path("service-loop-allowlist-reject");
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let wrong_uid = current_uid().wrapping_add(1);
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_until_shutdown_for_users(&server_listener, &[wrong_uid], signer(), shutdown_rx).await
    });

    assert!(
        sign_once(&path, &request()).await.is_err(),
        "wrong UID must be rejected before request processing"
    );
    shutdown_tx
        .send(true)
        .expect("shutdown receiver must exist");
    assert!(server.await.expect("service task must join").is_ok());

    let (replacement_tx, replacement_rx) = watch::channel(false);
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_until_shutdown_for_users(&server_listener, &[current_uid()], signer(), replacement_rx)
            .await
    });
    let result = sign_once(&path, &request())
        .await
        .expect("listener must remain usable after peer rejection");
    assert_eq!(result, signer().sign(&request()).expect("signer result"));
    replacement_tx
        .send(true)
        .expect("replacement shutdown receiver must exist");
    assert!(server
        .await
        .expect("replacement server task must join")
        .is_ok());
    drop(listener);
    std::fs::remove_file(path).expect("socket path must be removable after shutdown");
}

#[tokio::test]
async fn allowlist_service_loop_rejects_empty_allowlist() {
    let path = socket_path("service-loop-allowlist-empty");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let error = serve_until_shutdown_for_users(&listener, &[], signer(), shutdown_rx)
        .await
        .expect_err("empty allowlist must fail closed");
    assert!(matches!(error, SignerIpcError::PeerIdentityAllowlistEmpty));
    assert_eq!(
        error.to_string(),
        "private_ca_signer_ipc_peer_identity_allowlist_empty"
    );
    drop(listener);
    std::fs::remove_file(path).expect("socket path must be removable");
}

#[tokio::test]
async fn server_accepts_matching_peer_uid() {
    let path = socket_path("peer-uid-match");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        let uid = current_uid();
        async move { serve_one_for_user(&listener, uid, signer).await }
    });

    let request = request();
    let result = sign_once(&path, &request)
        .await
        .expect("matching peer UID must be accepted");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer must validate")
        .sign(&request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_rejects_wrong_peer_uid_and_listener_remains_usable() {
    let path = socket_path("peer-uid-mismatch");
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let wrong_uid = current_uid().wrapping_add(1);
    let server = tokio::spawn({
        let listener = Arc::clone(&listener);
        let signer = signer();
        async move { serve_one_for_user(&listener, wrong_uid, signer).await }
    });

    let _ = sign_once(&path, &request()).await;
    let error = server
        .await
        .expect("server task must join")
        .expect_err("wrong peer UID must fail closed");
    assert!(matches!(error, SignerIpcError::PeerIdentityMismatch { .. }));
    assert_eq!(
        error.to_string(),
        "private_ca_signer_ipc_peer_identity_mismatch"
    );

    let server = tokio::spawn({
        let listener = Arc::clone(&listener);
        let signer = signer();
        let uid = current_uid();
        async move { serve_one_for_user(&listener, uid, signer).await }
    });
    let request = request();
    let result = sign_once(&path, &request)
        .await
        .expect("listener must remain usable after peer rejection");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer must validate")
        .sign(&request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_accepts_peer_uid_from_allowlist() {
    let path = socket_path("peer-uid-allowlist-match");
    let listener = UnixListener::bind(&path).expect("socket must bind");
    let server = tokio::spawn({
        let signer = signer();
        let uid = current_uid();
        async move { serve_one_for_users(&listener, &[uid, uid.wrapping_add(1)], signer).await }
    });

    let result = sign_once(&path, &request())
        .await
        .expect("peer UID in allowlist must be accepted");
    assert_eq!(result, signer().sign(&request()).expect("signer result"));
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn server_rejects_empty_or_wrong_allowlist_and_remains_usable() {
    let path = socket_path("peer-uid-allowlist-reject");
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let empty_server = tokio::spawn({
        let listener = Arc::clone(&listener);
        let signer = signer();
        async move { serve_one_for_users(&listener, &[], signer).await }
    });
    let empty_error = empty_server
        .await
        .expect("empty allowlist task must join")
        .expect_err("empty allowlist must fail closed");
    assert!(matches!(
        empty_error,
        SignerIpcError::PeerIdentityAllowlistEmpty
    ));

    let wrong_uid = current_uid().wrapping_add(1);
    let wrong_server = tokio::spawn({
        let listener = Arc::clone(&listener);
        let signer = signer();
        async move { serve_one_for_users(&listener, &[wrong_uid], signer).await }
    });
    let _ = sign_once(&path, &request()).await;
    let wrong_error = wrong_server
        .await
        .expect("wrong allowlist task must join")
        .expect_err("wrong allowlist must fail closed");
    assert!(matches!(
        wrong_error,
        SignerIpcError::PeerIdentityMismatch { .. }
    ));

    let server = tokio::spawn({
        let listener = Arc::clone(&listener);
        let signer = signer();
        let uid = current_uid();
        async move { serve_one_for_users(&listener, &[uid], signer).await }
    });
    sign_once(&path, &request())
        .await
        .expect("listener must remain usable after allowlist rejection");
    assert!(server.await.expect("server task must join").is_ok());
    let _ = std::fs::remove_file(path);
}
