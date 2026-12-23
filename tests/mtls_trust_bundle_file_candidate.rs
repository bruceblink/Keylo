//! Acceptance for publishing one immutable file-backed trust bundle candidate.
//!
//! The candidate contains the exact bytes and manifest read together. A later
//! source-file change must not alter what gets published from that candidate,
//! and a rejected candidate must leave the previous runtime snapshot intact.

use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::mtls_trust_bundle_file::{
    publish_trust_bundle_file_candidate, read_trust_bundle_file, TrustBundleFileCandidate,
    TrustBundleFileError, TrustBundleFileManifest,
};
use keylo::mtls_trust_bundle_runtime::{MachineTrustBundleRuntime, TrustBundleRuntimeError};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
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
            "keylo-trust-file-candidate-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("candidate fixture directory must be created");
        Self {
            bundle: directory.join("bundle.pem"),
            manifest: directory.join("bundle.json"),
            directory,
        }
    }

    fn write(&self, version: u64, pem: &[u8], count: usize) {
        fs::write(&self.bundle, pem).expect("bundle must be written");
        let manifest = serde_json::json!({
            "version": version,
            "scope": "machine",
            "trust_domain": "example.test",
            "bundle_sha256": digest(pem),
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

#[test]
fn publishes_read_candidate_after_source_files_are_removed() {
    let files = Files::new();
    let pem = pem_certificate(ROOT_DER);
    files.write(1, &pem, 1);
    let candidate = read_trust_bundle_file(&files.bundle, &files.manifest)
        .expect("candidate must read from the source files");
    fs::remove_file(&files.bundle).expect("bundle source must be removable");
    fs::remove_file(&files.manifest).expect("manifest source must be removable");

    let runtime = MachineTrustBundleRuntime::new();
    let metadata = publish_trust_bundle_file_candidate(&runtime, &candidate)
        .expect("the immutable candidate must remain publishable");
    assert_eq!(metadata.version, 1);
    assert_eq!(metadata.bundle.sha256, digest(&pem));
    assert_eq!(
        runtime
            .snapshot()
            .expect("snapshot read must succeed")
            .expect("snapshot must exist")
            .metadata,
        metadata
    );
}

#[test]
fn rejected_candidate_does_not_replace_previous_snapshot() {
    let files = Files::new();
    let first_pem = pem_certificate(ROOT_DER);
    let second_pem = pem_certificate(INTERMEDIATE_DER);
    files.write(1, &first_pem, 1);
    let runtime = MachineTrustBundleRuntime::new();
    publish_trust_bundle_file_candidate(
        &runtime,
        &read_trust_bundle_file(&files.bundle, &files.manifest)
            .expect("initial candidate must read"),
    )
    .expect("initial candidate must publish");

    let bad = TrustBundleFileCandidate {
        pem_bytes: second_pem,
        manifest: TrustBundleFileManifest {
            version: 2,
            scope: "machine".to_owned(),
            trust_domain: "example.test".to_owned(),
            bundle_sha256: digest(&first_pem),
            certificate_count: 1,
        },
    };
    assert!(matches!(
        publish_trust_bundle_file_candidate(&runtime, &bad),
        Err(TrustBundleFileError::Runtime(
            TrustBundleRuntimeError::Bundle(_)
        ))
    ));
    assert_eq!(
        runtime
            .snapshot()
            .expect("snapshot read must succeed")
            .expect("previous snapshot must remain")
            .metadata
            .version,
        1
    );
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

fn digest(pem: &[u8]) -> String {
    hex::encode(Sha256::digest(pem))
}
