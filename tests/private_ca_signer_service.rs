#![cfg(unix)]

//! Recovery acceptance for the Tokio signer service loop.
//!
//! The first request uses a signer that reports `Unavailable`. The service
//! must close only that connection and keep accepting the next request.

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use keylo::{
    private_ca_signer::{
        CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner,
        SignerBoundaryError,
    },
    private_ca_signer_ipc::{serve_until_shutdown, sign_once},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use tokio::{net::UnixListener, sync::watch};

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

fn socket_path() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    let counter = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "keylo-signer-recovery-{}-{timestamp}-{counter}.sock",
        std::process::id()
    ))
}

struct FlakySigner {
    calls: AtomicUsize,
    fallback: SyntheticCertificateSigner,
}

impl FlakySigner {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            fallback: SyntheticCertificateSigner::new("issuer-a")
                .expect("synthetic issuer must validate"),
        }
    }
}

impl RestrictedCertificateSigner for FlakySigner {
    fn sign(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(SignerBoundaryError::Unavailable);
        }
        self.fallback.sign(request)
    }
}

#[tokio::test]
async fn unavailable_signer_connection_isolated_and_next_request_recovers() {
    let path = socket_path();
    let listener = Arc::new(UnixListener::bind(&path).expect("socket must bind"));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let flaky = Arc::new(FlakySigner::new());
    let server_listener = Arc::clone(&listener);
    let server_signer: Arc<dyn RestrictedCertificateSigner> = flaky.clone();
    let server = tokio::spawn(async move {
        serve_until_shutdown(&server_listener, server_signer, shutdown_rx).await
    });

    assert!(
        sign_once(&path, &request()).await.is_err(),
        "unavailable signer must close only the first connection"
    );
    let result = sign_once(&path, &request())
        .await
        .expect("the next request must recover through the same service loop");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("synthetic issuer must validate")
        .sign(&request())
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    assert_eq!(flaky.calls.load(Ordering::SeqCst), 2);

    shutdown_tx
        .send(true)
        .expect("shutdown receiver must exist");
    assert!(server.await.expect("service task must join").is_ok());
    drop(listener);
    std::fs::remove_file(path).expect("socket path must be removable after shutdown");
}
