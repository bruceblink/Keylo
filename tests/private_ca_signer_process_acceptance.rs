#![cfg(unix)]

//! Acceptance of the signer IPC boundary with a real separate OS process.
//!
//! The child process uses the synthetic metadata signer only. This test does
//! not represent private-key isolation, socket ACL verification, or a
//! production CA process.

use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use keylo::{
    private_ca_signer::CertificateSignRequest, private_ca_signer::RestrictedCertificateSigner,
    private_ca_signer_ipc::sign_once, private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, Instant},
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn separate_signer_process_round_trips_and_cleans_socket() {
    let directory = unique_directory();
    fs::create_dir(&directory).expect("acceptance directory must be created");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("acceptance directory must be private");
    let socket_path = directory.join("signer.sock");
    let mut process = Command::new(env!("CARGO_BIN_EXE_private_ca_signer_process"))
        .arg(&socket_path)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("signer process must spawn");

    if let Err(error) = wait_for_socket(&mut process, &socket_path).await {
        let output = process.wait_with_output().await.ok();
        let stderr = output
            .as_ref()
            .map(|output| String::from_utf8_lossy(&output.stderr).into_owned())
            .unwrap_or_default();
        let _ = fs::remove_dir_all(&directory);
        panic!("signer process did not publish its socket: {error}; stderr: {stderr}");
    }

    let request = CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        "order-process-1",
        "spiffe://example.test/workload/process",
        DIGEST,
    )
    .expect("test request must validate");
    let result = match sign_once(&socket_path, &request).await {
        Ok(result) => result,
        Err(error) => {
            let _ = process.kill().await;
            let _ = process.wait().await;
            let _ = fs::remove_dir_all(&directory);
            panic!("separate signer process must return metadata: {error}");
        }
    };
    let expected = SyntheticCertificateSigner::new("process-acceptance")
        .expect("synthetic signer namespace must validate")
        .sign(&request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);

    let output = process
        .wait_with_output()
        .await
        .expect("signer process must exit");
    assert!(
        output.status.success(),
        "signer process failed with status {:?} and stderr {:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !socket_path.exists(),
        "normal signer exit must remove socket"
    );
    fs::remove_dir(&directory).expect("acceptance directory must be removed");
}

fn unique_directory() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("klsp-{}-{timestamp}", std::process::id()))
}

async fn wait_for_socket(process: &mut Child, path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            return Err(io::Error::other(format!(
                "signer process exited before binding socket: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "signer process socket did not appear",
            ));
        }
        sleep(Duration::from_millis(10)).await;
    }
}
