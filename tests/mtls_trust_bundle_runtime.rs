use keylo::mtls_trust_bundle_runtime::{MachineTrustBundleRuntime, TrustBundleRuntimeError};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    thread,
};
use uuid::Uuid;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-trust-runtime-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create trust runtime fixture");
        Self(path)
    }

    fn ca(&self, name: &str) -> Vec<u8> {
        let certificate = self.0.join(format!("{name}.crt.pem"));
        let key = self.0.join(format!("{name}.key.pem"));
        run_openssl([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            "/CN=Keylo trust runtime CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path(&key),
            "-out",
            path(&certificate),
        ]);
        fs::read(certificate).expect("read trust runtime certificate")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn path(value: &Path) -> &str {
    value.to_str().expect("fixture path must be UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL required");
    assert!(status.success(), "OpenSSL command failed");
}

fn digest(pem: &[u8]) -> String {
    hex::encode(Sha256::digest(pem))
}

#[test]
fn publishes_increasing_versions_and_returns_root_snapshot() {
    let fixture = Fixture::new();
    let pem = fixture.ca("first");
    let runtime = MachineTrustBundleRuntime::new();
    let metadata = runtime
        .publish(
            1,
            "platform",
            "EXAMPLE.TEST",
            &pem,
            Some(&digest(&pem)),
            Some(1),
        )
        .expect("first bundle must publish");
    assert_eq!(metadata.version, 1);
    assert_eq!(metadata.trust_domain, "example.test");
    let snapshot = runtime
        .snapshot()
        .expect("snapshot read")
        .expect("bundle exists");
    assert_eq!(snapshot.metadata, metadata);
    assert_eq!(snapshot.roots.len(), 1);
}

#[test]
fn stale_or_mismatched_publish_keeps_previous_bundle() {
    let fixture = Fixture::new();
    let pem = fixture.ca("stable");
    let runtime = MachineTrustBundleRuntime::new();
    let hash = digest(&pem);
    runtime
        .publish(2, "platform", "example.test", &pem, Some(&hash), Some(1))
        .expect("initial publish");
    assert!(matches!(
        runtime.publish(2, "platform", "example.test", &pem, Some(&hash), Some(1)),
        Err(TrustBundleRuntimeError::StaleVersion { .. })
    ));
    assert_eq!(
        runtime.publish(3, "other", "example.test", &pem, Some(&hash), Some(1)),
        Err(TrustBundleRuntimeError::ScopeMismatch)
    );
    assert_eq!(
        runtime.publish(3, "platform", "other.test", &pem, Some(&hash), Some(1)),
        Err(TrustBundleRuntimeError::TrustDomainMismatch)
    );
    assert!(matches!(
        runtime.publish(3, "platform", "example.test", b"bad", None, None),
        Err(TrustBundleRuntimeError::Bundle(_))
    ));
    assert_eq!(
        runtime
            .snapshot()
            .expect("snapshot read")
            .expect("bundle exists")
            .metadata
            .version,
        2
    );
}

#[test]
fn restore_snapshot_if_current_rewinds_only_expected_version() {
    let fixture = Fixture::new();
    let first = fixture.ca("restore-first");
    let second = fixture.ca("restore-second");
    let runtime = MachineTrustBundleRuntime::new();
    runtime
        .publish(
            1,
            "platform",
            "example.test",
            &first,
            Some(&digest(&first)),
            Some(1),
        )
        .expect("first bundle must publish");
    let previous = runtime
        .snapshot()
        .expect("first snapshot read")
        .expect("first snapshot exists");
    runtime
        .publish(
            2,
            "platform",
            "example.test",
            &second,
            Some(&digest(&second)),
            Some(1),
        )
        .expect("second bundle must publish");
    assert!(runtime
        .restore_snapshot_if_current(2, Some(previous.clone()))
        .expect("restore must complete"));
    assert_eq!(
        runtime
            .snapshot()
            .expect("restored snapshot read")
            .expect("restored snapshot exists")
            .metadata
            .version,
        1
    );
    assert!(!runtime
        .restore_snapshot_if_current(2, Some(previous))
        .expect("wrong expected version must be a guarded no-op"));
    assert_eq!(
        runtime
            .snapshot()
            .expect("snapshot read after guarded no-op")
            .expect("snapshot remains available")
            .metadata
            .version,
        1
    );
}

#[test]
fn concurrent_snapshots_observe_a_complete_version() {
    let fixture = Fixture::new();
    let pem = fixture.ca("concurrent");
    let runtime = Arc::new(MachineTrustBundleRuntime::new());
    runtime
        .publish(
            1,
            "platform",
            "example.test",
            &pem,
            Some(&digest(&pem)),
            Some(1),
        )
        .expect("publish bundle");
    let threads = (0..8)
        .map(|_| {
            let runtime = runtime.clone();
            thread::spawn(move || {
                let snapshot = runtime
                    .snapshot()
                    .expect("snapshot read")
                    .expect("bundle exists");
                (snapshot.metadata.version, snapshot.roots.len())
            })
        })
        .collect::<Vec<_>>();
    for thread in threads {
        assert_eq!(thread.join().expect("snapshot thread"), (1, 1));
    }
}
