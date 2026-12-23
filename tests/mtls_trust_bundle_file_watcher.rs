use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::mtls_trust_bundle_file::{
    reload_trust_bundle_file, watch_trust_bundle_file, TrustBundleFileError,
};
use keylo::mtls_trust_bundle_runtime::{MachineTrustBundleRuntime, TrustBundleRuntimeError};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, time::Duration};
use tokio::{sync::watch, time::sleep};
use uuid::Uuid;

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");

struct Files {
    directory: PathBuf,
    bundle: PathBuf,
    manifest: PathBuf,
}

impl Files {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-trust-file-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("fixture directory must be created");
        Self {
            bundle: directory.join("bundle.pem"),
            manifest: directory.join("bundle.json"),
            directory,
        }
    }

    fn write(&self, version: u64, scope: &str, pem: &[u8], count: usize) {
        fs::write(&self.bundle, pem).expect("bundle must be written");
        let manifest = serde_json::json!({
            "version": version,
            "scope": scope,
            "trust_domain": "example.test",
            "bundle_sha256": hex::encode(Sha256::digest(pem)),
            "certificate_count": count,
        });
        fs::write(
            &self.manifest,
            serde_json::to_vec(&manifest).expect("manifest must encode"),
        )
        .expect("manifest must be written");
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn pem_certificate(der: &[u8]) -> Vec<u8> {
    let mut pem = b"-----BEGIN CERTIFICATE-----\n".to_vec();
    for chunk in STANDARD.encode(der).as_bytes().chunks(64) {
        pem.extend_from_slice(chunk);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    pem
}

fn snapshot_version(runtime: &MachineTrustBundleRuntime) -> u64 {
    runtime
        .snapshot()
        .expect("snapshot read must succeed")
        .expect("snapshot must exist")
        .metadata
        .version
}

#[test]
fn reload_rejects_bad_versions_metadata_and_sensitive_pem() {
    let files = Files::new();
    let root = pem_certificate(ROOT_DER);
    let intermediate = pem_certificate(INTERMEDIATE_DER);
    let runtime = MachineTrustBundleRuntime::new();
    files.write(1, "machine", &root, 1);
    assert_eq!(
        reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest)
            .expect("initial reload must succeed")
            .version,
        1
    );

    files.write(2, "machine", &intermediate, 1);
    reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest)
        .expect("version 2 reload must succeed");
    files.write(1, "machine", &intermediate, 1);
    assert!(matches!(
        reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest),
        Err(TrustBundleFileError::Runtime(
            TrustBundleRuntimeError::StaleVersion { .. }
        ))
    ));
    assert_eq!(snapshot_version(&runtime), 2);

    files.write(3, "machine", b"not-a-certificate", 1);
    assert!(matches!(
        reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest),
        Err(TrustBundleFileError::Runtime(
            TrustBundleRuntimeError::Bundle(_)
        ))
    ));
    files.write(3, "other", &intermediate, 1);
    assert!(matches!(
        reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest),
        Err(TrustBundleFileError::Runtime(
            TrustBundleRuntimeError::ScopeMismatch
        ))
    ));
    files.write(3, "machine", &intermediate, 2);
    assert!(matches!(
        reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest),
        Err(TrustBundleFileError::Runtime(
            TrustBundleRuntimeError::Bundle(_)
        ))
    ));
    files.write(
        3,
        "machine",
        b"-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----\n",
        1,
    );
    assert!(matches!(
        reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest),
        Err(TrustBundleFileError::SensitivePem)
    ));
    assert_eq!(snapshot_version(&runtime), 2);
}

#[tokio::test]
async fn watcher_reloads_versions_and_stops_cleanly() {
    let files = Files::new();
    let root = pem_certificate(ROOT_DER);
    let intermediate = pem_certificate(INTERMEDIATE_DER);
    files.write(1, "machine", &root, 1);
    let runtime = MachineTrustBundleRuntime::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(watch_trust_bundle_file(
        runtime.clone(),
        files.bundle.clone(),
        files.manifest.clone(),
        Duration::from_millis(10),
        shutdown_rx,
    ));
    wait_for_version(&runtime, 1).await;
    files.write(2, "machine", &intermediate, 1);
    wait_for_version(&runtime, 2).await;
    shutdown_tx
        .send(true)
        .expect("shutdown receiver must exist");
    task.await
        .expect("watcher task must join")
        .expect("watcher must stop cleanly");
}

async fn wait_for_version(runtime: &MachineTrustBundleRuntime, expected: u64) {
    for _ in 0..100 {
        if runtime
            .snapshot()
            .expect("snapshot read must succeed")
            .is_some_and(|snapshot| snapshot.metadata.version == expected)
        {
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("watcher did not publish version {expected}");
}
