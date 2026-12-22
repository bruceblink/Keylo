use keylo::mtls_identity::{
    parse_leaf_uri_san, parse_spiffe_uri, SpiffeUriSanCandidate, UriSanCandidateError,
};
use rustls::pki_types::{pem::PemObject, CertificateDer};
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
            "keylo-mtls-identity-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create identity test directory");
        Self { path }
    }

    fn generate_ca(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.ca.crt.pem"));
        let private_key = self.path.join(format!("{name}.ca.key.pem"));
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
            &format!("/CN={name} Identity Test CA"),
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path(&private_key),
            "-out",
            path(&certificate),
        ]);
        (certificate, private_key)
    }

    fn generate_leaf(
        &self,
        name: &str,
        ca_certificate: &Path,
        ca_key: &Path,
        subject_alt_name: Option<&str>,
    ) -> PathBuf {
        let certificate = self.path.join(format!("{name}.crt.pem"));
        let private_key = self.path.join(format!("{name}.key.pem"));
        let csr = self.path.join(format!("{name}.csr.pem"));
        let extension_file = self.path.join(format!("{name}.ext"));
        let mut extensions = String::from(
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=critical,clientAuth\n",
        );
        if let Some(subject_alt_name) = subject_alt_name {
            extensions.push_str(&format!("subjectAltName={subject_alt_name}\n"));
        }
        fs::write(&extension_file, extensions).expect("write identity certificate extensions");
        run_openssl([
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            path(&private_key),
            "-out",
            path(&csr),
        ]);
        run_openssl([
            "x509",
            "-req",
            "-in",
            path(&csr),
            "-CA",
            path(ca_certificate),
            "-CAkey",
            path(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            path(&extension_file),
            "-out",
            path(&certificate),
        ]);
        certificate
    }
}

impl Drop for CertificateFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn path(path: &Path) -> &str {
    path.to_str().expect("temporary certificate path is UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for the identity parser test");
    assert!(status.success(), "OpenSSL command failed");
}

fn leaf_der(certificate: &Path) -> Vec<u8> {
    let bytes = fs::read(certificate).expect("read leaf certificate");
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .expect("decode leaf certificate PEM");
    assert_eq!(certificates.len(), 1);
    certificates[0].as_ref().to_vec()
}

fn parse_certificate(certificate: &Path) -> Result<SpiffeUriSanCandidate, UriSanCandidateError> {
    parse_leaf_uri_san(&leaf_der(certificate))
}

#[test]
fn parses_a_verified_leaf_with_one_spiffe_uri_san() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("valid");
    let certificate = fixture.generate_leaf(
        "valid-client",
        &ca_certificate,
        &ca_key,
        Some("URI:spiffe://EXAMPLE.TEST/workload/api"),
    );

    let candidate = parse_certificate(&certificate).expect("valid URI SAN must parse");
    assert_eq!(candidate.raw_uri(), "spiffe://EXAMPLE.TEST/workload/api");
    assert_eq!(candidate.trust_domain(), "example.test");
    assert_eq!(candidate.workload_path(), "/workload/api");
    assert_eq!(
        candidate.canonical_uri(),
        "spiffe://example.test/workload/api"
    );
}

#[test]
fn rejects_dns_only_and_missing_subject_alternative_name() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("missing-san");
    let dns_certificate = fixture.generate_leaf(
        "dns-only",
        &ca_certificate,
        &ca_key,
        Some("DNS:workload.example.test"),
    );
    let missing_certificate = fixture.generate_leaf("missing", &ca_certificate, &ca_key, None);

    assert!(matches!(
        parse_certificate(&dns_certificate),
        Err(UriSanCandidateError::NonUriSubjectAlternativeName)
    ));
    assert!(matches!(
        parse_certificate(&missing_certificate),
        Err(UriSanCandidateError::MissingSubjectAlternativeName)
    ));
}

#[test]
fn rejects_malformed_leaf_der() {
    assert!(matches!(
        parse_leaf_uri_san(&[0x30, 0x01, 0x00]),
        Err(UriSanCandidateError::InvalidCertificate)
    ));
}

#[test]
fn rejects_multiple_and_duplicate_uri_sans() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("multiple-san");
    let multiple_certificate = fixture.generate_leaf(
        "multiple",
        &ca_certificate,
        &ca_key,
        Some("URI:spiffe://example.test/one,URI:spiffe://example.test/two"),
    );
    let duplicate_certificate = fixture.generate_leaf(
        "duplicate",
        &ca_certificate,
        &ca_key,
        Some("URI:spiffe://example.test/one,URI:spiffe://example.test/one"),
    );

    assert!(matches!(
        parse_certificate(&multiple_certificate),
        Err(UriSanCandidateError::MultipleUriSans)
    ));
    assert!(matches!(
        parse_certificate(&duplicate_certificate),
        Err(UriSanCandidateError::DuplicateUriSan)
    ));
}

#[test]
fn rejects_invalid_spiffe_uri_components() {
    for raw_uri in [
        "https://example.test/workload",
        "spiffe:///workload",
        "spiffe://example.test/",
        "spiffe://example.test/workload?query=1",
        "spiffe://example.test/workload#fragment",
        "spiffe://user@example.test/workload",
        "spiffe://example.test:443/workload",
    ] {
        assert!(
            parse_spiffe_uri(raw_uri).is_err(),
            "invalid SPIFFE URI must fail: {raw_uri}"
        );
    }
}
