//! Tokio Unix IPC acceptance for the bounded CRL signer protocol.

#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};

use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_signer_ipc::{
        bind_private_socket, serve_one, serve_one_for_user, serve_until_shutdown, sign_once,
        CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponse,
        MAX_CRL_SIGNER_IPC_FRAME_BYTES,
    },
};
use sha2::{Digest, Sha256};
use tokio::{io::AsyncWriteExt, net::UnixStream, sync::watch};
use uuid::Uuid;

const CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

#[derive(Clone)]
struct StaticResponder(CrlSignerIpcResponse);

impl keylo::private_ca_crl_signer_ipc::CrlSignerIpcResponder for StaticResponder {
    fn respond(
        &self,
        _request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        Ok(self.0.clone())
    }
}

fn snapshot() -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "ipc-domain".to_owned(),
        "ipc.example.test".to_owned(),
        Some("ipc-tenant".to_owned()),
        Some("ipc-organization".to_owned()),
        vec![CertificateRevocationListEntry {
            id: "revocation-1".to_owned(),
            tenant_id: Some("ipc-tenant".to_owned()),
            organization_id: Some("ipc-organization".to_owned()),
            trust_domain_id: "ipc-domain".to_owned(),
            trust_domain: "ipc.example.test".to_owned(),
            certificate_id: "certificate-1".to_owned(),
            serial_number: "01".to_owned(),
            certificate_sha256: "a".repeat(64),
            revoked_at: chrono::NaiveDateTime::parse_from_str(
                "2026-12-20T00:00:00",
                "%Y-%m-%dT%H:%M:%S",
            )
            .expect("fixed timestamp must parse"),
            reason: "keyCompromise".to_owned(),
        }],
    )
}

fn response() -> CrlSignerIpcResponse {
    let artifact = verify_private_ca_crl_artifact_with_issuer(CRL_DER, ISSUER_DER, &snapshot())
        .expect("fixture CRL must verify");
    let result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )
    .expect("fixture result must validate");
    CrlSignerIpcResponse::new(CRL_DER.to_vec(), ISSUER_DER.to_vec(), result)
        .expect("fixture response must validate")
}

fn request() -> CrlSignerIpcRequest {
    CrlSignerIpcRequest::new(
        "ipc-domain",
        response().signer_result().snapshot_sha256(),
        1,
        vec!["01".to_owned()],
    )
    .expect("fixture request must validate")
}

fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from("/tmp").join(format!("kci-{}", Uuid::new_v4()));
    fs::create_dir(&root).expect("IPC directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("IPC directory must be private");
    (root.clone(), root.join("signer.sock"))
}

async fn write_raw_frame(path: &PathBuf, length: u32, payload: &[u8]) -> std::io::Result<()> {
    let mut stream = UnixStream::connect(path).await?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(payload).await
}

#[tokio::test]
async fn roundtrip_uses_only_bounded_public_material() {
    let (root, path) = socket_path();
    let listener = Arc::new(bind_private_socket(&path).expect("private socket must bind"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let responder = Arc::new(StaticResponder(response()));
    let listener_for_server = listener.clone();
    let server = tokio::spawn(async move { serve_one(&listener_for_server, responder).await });
    let result = sign_once(&path, &request())
        .await
        .expect("roundtrip must succeed");
    server
        .await
        .expect("server task must join")
        .expect("server must succeed");
    assert_eq!(result.der(), CRL_DER);
    assert_eq!(result.issuer_der(), ISSUER_DER);
    assert!(result.signer_result().metadata().issuer.contains("Keylo"));
    assert!(!String::from_utf8_lossy(result.der()).contains("PRIVATE KEY"));
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn malformed_unknown_zero_and_oversized_frames_fail_closed() {
    let cases = [
        (
            br#"{"unexpected":true}"#.as_slice(),
            "private_ca_crl_signer_ipc_decode",
        ),
        (&b""[..], "private_ca_crl_signer_ipc_frame_length_invalid"),
    ];
    for (payload, _expected) in cases {
        let (root, path) = socket_path();
        let listener = Arc::new(bind_private_socket(&path).expect("private socket must bind"));
        let responder = Arc::new(StaticResponder(response()));
        let listener_for_server = listener.clone();
        let server = tokio::spawn(async move { serve_one(&listener_for_server, responder).await });
        write_raw_frame(
            &path,
            if payload.is_empty() {
                0
            } else {
                payload.len() as u32
            },
            payload,
        )
        .await
        .expect("raw frame must write");
        let error = server
            .await
            .expect("server task must join")
            .expect_err("frame must fail");
        assert!(matches!(
            error,
            CrlSignerIpcError::Decode(_) | CrlSignerIpcError::FrameLengthInvalid
        ));
        let _ = fs::remove_dir_all(root);
    }

    let (root, path) = socket_path();
    let listener = Arc::new(bind_private_socket(&path).expect("private socket must bind"));
    let responder = Arc::new(StaticResponder(response()));
    let listener_for_server = listener.clone();
    let server = tokio::spawn(async move { serve_one(&listener_for_server, responder).await });
    write_raw_frame(&path, (MAX_CRL_SIGNER_IPC_FRAME_BYTES + 1) as u32, &[])
        .await
        .expect("oversized header must write");
    let error = server
        .await
        .expect("server task must join")
        .expect_err("oversized frame must fail");
    assert!(matches!(error, CrlSignerIpcError::FrameTooLarge));
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn bad_connection_isolated_and_shutdown_is_controlled() {
    let (root, path) = socket_path();
    let listener = Arc::new(bind_private_socket(&path).expect("private socket must bind"));
    let responder = Arc::new(StaticResponder(response()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener_for_server = listener.clone();
    let server = tokio::spawn(async move {
        serve_until_shutdown(&listener_for_server, responder, shutdown_rx).await
    });
    write_raw_frame(&path, 4, b"bad!")
        .await
        .expect("bad frame must write");
    let result = sign_once(&path, &request())
        .await
        .expect("next connection must work");
    assert_eq!(result.der(), CRL_DER);
    shutdown_tx.send(true).expect("shutdown signal must send");
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server must stop")
        .expect("server task must join")
        .expect("server must stop cleanly");
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn peer_uid_mismatch_fails_before_request_processing() {
    let (root, path) = socket_path();
    let listener = Arc::new(bind_private_socket(&path).expect("private socket must bind"));
    let responder = Arc::new(StaticResponder(response()));
    let expected = unsafe { libc::geteuid() }.saturating_add(1);
    let listener_for_server = listener.clone();
    let server =
        tokio::spawn(
            async move { serve_one_for_user(&listener_for_server, expected, responder).await },
        );
    let _ = sign_once(&path, &request()).await;
    let error = server
        .await
        .expect("server task must join")
        .expect_err("uid mismatch must fail");
    assert!(matches!(error, CrlSignerIpcError::Peer(_)));
    let _ = fs::remove_dir_all(root);
}
