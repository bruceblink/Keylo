use keylo::mtls_trust_bundle::{load_pem_bundle, load_pem_bundle_file, TrustBundleError};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-mtls-trust-bundle-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create trust bundle fixture directory");
        Self { path }
    }

    fn ca(&self) -> PathBuf {
        let path = self.path.join("ca.pem");
        let key = self.path.join("ca.key.pem");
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
            "/CN=Keylo trust bundle CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path_string(&key),
            "-out",
            path_string(&path),
        ]);
        path
    }
}

impl Drop for CertificateFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn path_string(path: &Path) -> &str {
    path.to_str().expect("fixture path must be UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for trust bundle tests");
    assert!(status.success(), "OpenSSL command failed");
}

#[test]
fn loads_one_pem_root_and_reports_stable_metadata() {
    let fixture = CertificateFixture::new();
    let path = fixture.ca();
    let pem = fs::read(&path).expect("read trust bundle PEM");
    let expected_sha256 = hex::encode(Sha256::digest(&pem));
    let (roots, metadata) = load_pem_bundle_file(&path, Some(&expected_sha256), Some(1))
        .expect("valid trust bundle must load");
    assert_eq!(roots.len(), 1);
    assert_eq!(metadata.certificate_count, 1);
    assert_eq!(metadata.sha256, expected_sha256);
}

#[test]
fn rejects_empty_bad_and_duplicate_bundles() {
    assert!(matches!(
        load_pem_bundle(b"", None, None),
        Err(TrustBundleError::EmptyBundle)
    ));
    assert!(matches!(
        load_pem_bundle(
            b"-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n",
            None,
            None
        ),
        Err(TrustBundleError::InvalidPem { .. })
    ));

    let fixture = CertificateFixture::new();
    let path = fixture.ca();
    let pem = fs::read(path).expect("read trust bundle PEM");
    let mut duplicate = pem.clone();
    duplicate.extend_from_slice(&pem);
    assert!(matches!(
        load_pem_bundle(&duplicate, None, None),
        Err(TrustBundleError::DuplicateCertificate { index: 1, .. })
    ));
}

#[test]
fn rejects_hash_and_count_mismatches_without_building_roots() {
    let fixture = CertificateFixture::new();
    let path = fixture.ca();
    let pem = fs::read(&path).expect("read trust bundle PEM");
    assert!(matches!(
        load_pem_bundle(&pem, Some(&"00".repeat(32)), None),
        Err(TrustBundleError::Sha256Mismatch { .. })
    ));
    assert!(matches!(
        load_pem_bundle(&pem, None, Some(2)),
        Err(TrustBundleError::CertificateCountMismatch {
            expected: 2,
            actual: 1
        })
    ));
}
