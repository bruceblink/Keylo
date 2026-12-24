//! CRL DER artifact binding tests.

use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_artifact::{
        verify_private_ca_crl_artifact, verify_private_ca_crl_artifact_with_issuer,
        verify_private_ca_crl_artifact_with_issuer_and_metadata,
        verify_private_ca_crl_artifact_with_metadata, CrlArtifactMetadata,
        PrivateCaCrlArtifactError,
    },
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;
use x509_parser::prelude::parse_x509_crl;

const CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl.der");
const SIGNED_CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const SIGNED_CRL_ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");
const OTHER_ISSUER_DER: &[u8] = include_bytes!("fixtures/root.der");

#[test]
fn signed_crl_rejects_verifier_clock_outside_freshness_window() {
    use keylo::private_ca_crl_freshness::{
        validate_verified_crl_freshness, CrlFreshnessError, CrlFreshnessPolicy,
    };

    let snapshot = snapshot_with_serials(&["01"]);
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        &snapshot,
    )
    .expect("OpenSSL-signed CRL must verify against its issuer");
    let start = artifact.metadata().this_update;
    let end = artifact.metadata().next_update.expect("CRL has nextUpdate");
    let policy = CrlFreshnessPolicy::new(end - start, end - start).unwrap();
    for time in [start, start + 60, end - 1] {
        assert_eq!(
            validate_verified_crl_freshness(&artifact, time, policy),
            Ok(())
        );
    }
    for time in [start - 60, start - 1] {
        assert_eq!(
            validate_verified_crl_freshness(&artifact, time, policy),
            Err(CrlFreshnessError::NotYetValid)
        );
    }
    for time in [end, end + 1, end + 60] {
        assert_eq!(
            validate_verified_crl_freshness(&artifact, time, policy),
            Err(CrlFreshnessError::Expired)
        );
    }
    let short_policy = CrlFreshnessPolicy::new(60, end - start).unwrap();
    assert_eq!(
        validate_verified_crl_freshness(&artifact, start + 60, short_policy),
        Ok(())
    );
    assert_eq!(
        validate_verified_crl_freshness(&artifact, start + 61, short_policy),
        Err(CrlFreshnessError::Stale)
    );
}

fn snapshot_with_serials(serials: &[&str]) -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "crl-domain".to_owned(),
        "crl.example.test".to_owned(),
        Some("crl-tenant".to_owned()),
        Some("crl-organization".to_owned()),
        serials
            .iter()
            .enumerate()
            .map(|(index, serial)| CertificateRevocationListEntry {
                id: format!("revocation-{index}"),
                tenant_id: Some("crl-tenant".to_owned()),
                organization_id: Some("crl-organization".to_owned()),
                trust_domain_id: "crl-domain".to_owned(),
                trust_domain: "crl.example.test".to_owned(),
                certificate_id: format!("certificate-{index}"),
                serial_number: (*serial).to_owned(),
                certificate_sha256: "a".repeat(64),
                revoked_at: chrono::NaiveDateTime::parse_from_str(
                    &format!("2026-12-20T00:00:{index:02}"),
                    "%Y-%m-%dT%H:%M:%S",
                )
                .expect("test timestamp must parse"),
                reason: "keyCompromise".to_owned(),
            })
            .collect(),
    )
}

#[test]
fn crl_artifact_binds_der_digest_snapshot_fingerprint_and_serials() {
    let snapshot = snapshot_with_serials(&["01"]);
    let artifact = verify_private_ca_crl_artifact(CRL_DER, &snapshot)
        .expect("fixture CRL must bind to the metadata snapshot");

    assert_eq!(artifact.der(), CRL_DER);
    assert_eq!(
        artifact.artifact_sha256(),
        hex::encode(Sha256::digest(CRL_DER))
    );
    assert_eq!(
        artifact.snapshot_sha256(),
        snapshot
            .canonical_sha256()
            .expect("fixture snapshot must have a canonical fingerprint")
    );
    assert_eq!(artifact.snapshot_entry_count(), 1);
    assert_eq!(artifact.serial_numbers(), &["01".to_owned()]);
    assert_eq!(
        artifact.metadata().issuer,
        "C=US, O=Keylo Test, CN=Keylo CRL CA"
    );
    assert!(artifact.metadata().next_update.is_some());
    assert!(!String::from_utf8_lossy(artifact.der()).contains("PRIVATE KEY"));
}

#[test]
fn crl_artifact_rejects_malformed_trailing_and_truncated_der() {
    let snapshot = snapshot_with_serials(&["01"]);
    assert_eq!(
        verify_private_ca_crl_artifact(&[], &snapshot),
        Err(PrivateCaCrlArtifactError::DerInvalid)
    );

    let mut trailing = CRL_DER.to_vec();
    trailing.push(0);
    assert_eq!(
        verify_private_ca_crl_artifact(&trailing, &snapshot),
        Err(PrivateCaCrlArtifactError::DerTrailingBytes)
    );

    assert_eq!(
        verify_private_ca_crl_artifact(&CRL_DER[..CRL_DER.len() - 1], &snapshot),
        Err(PrivateCaCrlArtifactError::DerInvalid)
    );
}

#[test]
fn crl_artifact_rejects_duplicate_and_mismatched_serial_metadata() {
    let duplicate = snapshot_with_serials(&["01", "01"]);
    assert_eq!(
        verify_private_ca_crl_artifact(CRL_DER, &duplicate),
        Err(PrivateCaCrlArtifactError::DuplicateSerial)
    );

    let wrong_serial = snapshot_with_serials(&["02"]);
    assert_eq!(
        verify_private_ca_crl_artifact(CRL_DER, &wrong_serial),
        Err(PrivateCaCrlArtifactError::SerialSetMismatch)
    );

    let missing = snapshot_with_serials(&[]);
    assert_eq!(
        verify_private_ca_crl_artifact(CRL_DER, &missing),
        Err(PrivateCaCrlArtifactError::EntryCountMismatch)
    );
}

#[test]
fn crl_artifact_compares_bounded_issuer_and_update_metadata() {
    let snapshot = snapshot_with_serials(&["01"]);
    let artifact = verify_private_ca_crl_artifact(CRL_DER, &snapshot).expect("valid artifact");

    let expected = artifact.metadata().clone();
    verify_private_ca_crl_artifact_with_metadata(CRL_DER, &snapshot, Some(&expected))
        .expect("matching bounded metadata must be accepted");

    let mut wrong_issuer = expected.clone();
    wrong_issuer.issuer = "C=US, O=Other, CN=Other CA".to_owned();
    assert_eq!(
        verify_private_ca_crl_artifact_with_metadata(CRL_DER, &snapshot, Some(&wrong_issuer)),
        Err(PrivateCaCrlArtifactError::IssuerMismatch)
    );

    let mut wrong_time = expected;
    wrong_time.this_update += 1;
    assert_eq!(
        verify_private_ca_crl_artifact_with_metadata(CRL_DER, &snapshot, Some(&wrong_time)),
        Err(PrivateCaCrlArtifactError::ThisUpdateMismatch)
    );
}

#[test]
fn crl_artifact_verifies_issuer_name_and_signature_and_rejects_tampering() {
    let snapshot = snapshot_with_serials(&["01"]);
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        &snapshot,
    )
    .expect("fixture CRL signature must verify with its issuer certificate");
    assert_eq!(artifact.serial_numbers(), &["01".to_owned()]);

    let mut tampered_signature = SIGNED_CRL_DER.to_vec();
    *tampered_signature
        .last_mut()
        .expect("signed CRL must contain a signature") ^= 1;
    assert_eq!(
        verify_private_ca_crl_artifact_with_issuer(
            &tampered_signature,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
        ),
        Err(PrivateCaCrlArtifactError::SignatureInvalid)
    );

    let mut issuer_with_trailing_bytes = SIGNED_CRL_ISSUER_DER.to_vec();
    issuer_with_trailing_bytes.push(0);
    assert_eq!(
        verify_private_ca_crl_artifact_with_issuer(
            SIGNED_CRL_DER,
            &issuer_with_trailing_bytes,
            &snapshot,
        ),
        Err(PrivateCaCrlArtifactError::IssuerDerTrailingBytes)
    );

    assert_eq!(
        verify_private_ca_crl_artifact_with_issuer(SIGNED_CRL_DER, &[], &snapshot),
        Err(PrivateCaCrlArtifactError::IssuerDerInvalid)
    );
    assert_eq!(
        verify_private_ca_crl_artifact_with_issuer(
            SIGNED_CRL_DER,
            &SIGNED_CRL_ISSUER_DER[..SIGNED_CRL_ISSUER_DER.len() - 1],
            &snapshot,
        ),
        Err(PrivateCaCrlArtifactError::IssuerDerInvalid)
    );
    assert_eq!(
        verify_private_ca_crl_artifact_with_issuer(SIGNED_CRL_DER, OTHER_ISSUER_DER, &snapshot),
        Err(PrivateCaCrlArtifactError::IssuerNameMismatch)
    );
}

struct OpenSslFixture {
    directory: PathBuf,
}

impl OpenSslFixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-private-ca-crl-artifact-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("private OpenSSL directory must be created");
        fs::create_dir(directory.join("newcerts")).expect("newcerts directory must be created");
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn generate_crl(&self) -> Vec<u8> {
        let key = self.path("ca.key.pem");
        let certificate = self.path("ca.cert.pem");
        run_openssl(
            "generate synthetic CRL CA",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "30",
                "-subj",
                "/C=US/O=Keylo Test/CN=Fresh CRL CA",
                "-keyout",
                path_arg(&key).as_str(),
                "-out",
                path_arg(&certificate).as_str(),
            ],
        );
        fs::write(self.path("serial"), "1000\n").expect("serial file must be written");
        fs::write(self.path("crlnumber"), "1000\n").expect("CRL number must be written");
        fs::write(
            self.path("index.txt"),
            "R\t291231235959Z\t261220000000Z,keyCompromise\tA1B2C3\tunknown\t/C=US/O=Keylo Test/CN=Revoked One\nR\t291231235959Z\t261220000100Z,cessationOfOperation\tD4E5F6\tunknown\t/C=US/O=Keylo Test/CN=Revoked Two\n",
        )
        .expect("index file must be written");
        let config = self.path("openssl.cnf");
        fs::write(
            &config,
            format!(
                "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {}\nnew_certs_dir = {}\ncertificate = {}\nprivate_key = {}\nserial = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 7\ncrl_extensions = crl_ext\n[ crl_ext ]\nauthorityKeyIdentifier = keyid:always\n",
                path_arg(&self.path("index.txt")),
                path_arg(&self.path("newcerts")),
                path_arg(&certificate),
                path_arg(&key),
                path_arg(&self.path("serial")),
                path_arg(&self.path("crlnumber")),
            ),
        )
        .expect("OpenSSL config must be written");
        let crl_pem = self.path("fresh.crl.pem");
        run_openssl(
            "generate fresh CRL from synthetic index",
            &[
                "ca",
                "-config",
                path_arg(&config).as_str(),
                "-gencrl",
                "-batch",
                "-out",
                path_arg(&crl_pem).as_str(),
            ],
        );
        let crl_der = self.path("fresh.crl.der");
        run_openssl(
            "convert fresh CRL to DER",
            &[
                "crl",
                "-in",
                path_arg(&crl_pem).as_str(),
                "-outform",
                "DER",
                "-out",
                path_arg(&crl_der).as_str(),
            ],
        );
        fs::read(crl_der).expect("fresh CRL DER must be readable")
    }

    fn issuer_der(&self) -> Vec<u8> {
        let certificate = self.path("ca.cert.pem");
        let issuer_der = self.path("ca.cert.der");
        run_openssl(
            "convert fresh CRL issuer certificate to DER",
            &[
                "x509",
                "-in",
                path_arg(&certificate).as_str(),
                "-outform",
                "DER",
                "-out",
                path_arg(&issuer_der).as_str(),
            ],
        );
        fs::read(issuer_der).expect("fresh CRL issuer DER must be readable")
    }
}

impl Drop for OpenSslFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
}

fn run_openssl(operation: &str, arguments: &[&str]) {
    let status = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}

#[test]
#[ignore = "requires the local OpenSSL command"]
fn fresh_openssl_crl_artifact_acceptance_and_negative_cases() {
    let fixture = OpenSslFixture::new();
    let der = fixture.generate_crl();
    let issuer_der = fixture.issuer_der();
    let (_, crl) = parse_x509_crl(&der).expect("fresh OpenSSL CRL must parse");
    let serials: Vec<String> = crl
        .iter_revoked_certificates()
        .map(|entry| entry.raw_serial_as_string())
        .collect();
    assert_eq!(serials.len(), 2);
    let serial_refs: Vec<&str> = serials.iter().map(String::as_str).collect();
    let snapshot = snapshot_with_serials(&serial_refs);
    let expected = CrlArtifactMetadata {
        issuer: crl.issuer().to_string(),
        this_update: crl.last_update().timestamp(),
        next_update: crl.next_update().map(|value| value.timestamp()),
    };
    let artifact = verify_private_ca_crl_artifact_with_metadata(&der, &snapshot, Some(&expected))
        .expect("fresh OpenSSL CRL must bind to its snapshot");
    assert_eq!(artifact.snapshot_entry_count(), 2);
    verify_private_ca_crl_artifact_with_issuer_and_metadata(
        &der,
        &issuer_der,
        &snapshot,
        Some(&expected),
    )
    .expect("fresh OpenSSL CRL signature must verify with its issuer certificate");

    let mut tampered = der.clone();
    let serial_bytes = crl
        .iter_revoked_certificates()
        .next()
        .expect("fresh CRL has a first entry")
        .raw_serial();
    let offset = tampered
        .windows(serial_bytes.len())
        .rposition(|window| window == serial_bytes)
        .expect("first serial must occur in DER");
    tampered[offset] ^= 1;
    assert_eq!(
        verify_private_ca_crl_artifact(&tampered, &snapshot),
        Err(PrivateCaCrlArtifactError::SerialSetMismatch)
    );
    assert_eq!(
        verify_private_ca_crl_artifact(&der[..der.len() - 1], &snapshot),
        Err(PrivateCaCrlArtifactError::DerInvalid)
    );
    let mut signature_tampered = der.clone();
    *signature_tampered
        .last_mut()
        .expect("fresh CRL must contain a signature") ^= 1;
    assert_eq!(
        verify_private_ca_crl_artifact_with_issuer(&signature_tampered, &issuer_der, &snapshot),
        Err(PrivateCaCrlArtifactError::SignatureInvalid)
    );
    let only_first = snapshot_with_serials(&[serials[0].as_str()]);
    assert_eq!(
        verify_private_ca_crl_artifact(&der, &only_first),
        Err(PrivateCaCrlArtifactError::EntryCountMismatch)
    );
    assert_eq!(artifact.der(), der.as_slice());
}
