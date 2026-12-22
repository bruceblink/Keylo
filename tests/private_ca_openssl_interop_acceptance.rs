//! Ignored acceptance for an external OpenSSL CA and the T4.2 metadata helpers.
//!
//! The fixture creates a disposable RSA root, online intermediate, and server
//! leaf with OpenSSL. Only public DER is passed to Keylo; keys, PEM, CSRs and
//! extension files remain in the temporary directory and are removed on drop.

use keylo::{
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_at, verify_certificate_delivery_for_request_at,
    },
    private_ca_chain::verify_certificate_chain_at,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tokio::task::yield_now;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

struct OpenSslFixture {
    directory: PathBuf,
}

impl OpenSslFixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-private-ca-openssl-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("OpenSSL fixture directory must be created");
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn generate_root(&self) -> (PathBuf, PathBuf) {
        let key = self.path("root.key.pem");
        let certificate = self.path("root.crt.pem");
        run_openssl(
            "generate root CA",
            &[
                "req".to_owned(),
                "-x509".to_owned(),
                "-newkey".to_owned(),
                "rsa:2048".to_owned(),
                "-nodes".to_owned(),
                "-sha256".to_owned(),
                "-days".to_owned(),
                "7".to_owned(),
                "-subj".to_owned(),
                "/C=US/O=Keylo Test/CN=Keylo Test Root CA".to_owned(),
                "-addext".to_owned(),
                "basicConstraints=critical,CA:TRUE,pathlen:1".to_owned(),
                "-addext".to_owned(),
                "keyUsage=critical,keyCertSign,cRLSign".to_owned(),
                "-keyout".to_owned(),
                path_arg(&key),
                "-out".to_owned(),
                path_arg(&certificate),
            ],
        );
        (certificate, key)
    }

    fn generate_intermediate(&self, root_certificate: &Path, root_key: &Path) -> PathBuf {
        let key = self.path("online-intermediate.key.pem");
        let csr = self.path("online-intermediate.csr.pem");
        let certificate = self.path("online-intermediate.crt.pem");
        let extension_file = self.path("online-intermediate.extensions");
        write_file(
            &extension_file,
            "basicConstraints=critical,CA:TRUE,pathlen:0\n\
             keyUsage=critical,keyCertSign,cRLSign\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid,issuer\n",
        );
        run_openssl(
            "generate online intermediate CSR",
            &[
                "req".to_owned(),
                "-new".to_owned(),
                "-newkey".to_owned(),
                "rsa:2048".to_owned(),
                "-nodes".to_owned(),
                "-sha256".to_owned(),
                "-subj".to_owned(),
                "/C=US/O=Keylo Test/CN=Keylo Test Online Intermediate".to_owned(),
                "-keyout".to_owned(),
                path_arg(&key),
                "-out".to_owned(),
                path_arg(&csr),
            ],
        );
        run_openssl(
            "sign online intermediate certificate",
            &[
                "x509".to_owned(),
                "-req".to_owned(),
                "-in".to_owned(),
                path_arg(&csr),
                "-CA".to_owned(),
                path_arg(root_certificate),
                "-CAkey".to_owned(),
                path_arg(root_key),
                "-CAcreateserial".to_owned(),
                "-days".to_owned(),
                "6".to_owned(),
                "-sha256".to_owned(),
                "-extfile".to_owned(),
                path_arg(&extension_file),
                "-out".to_owned(),
                path_arg(&certificate),
            ],
        );
        certificate
    }

    fn generate_server(
        &self,
        intermediate_certificate: &Path,
        intermediate_key: &Path,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let key = self.path("server.key.pem");
        let csr = self.path("server.csr.pem");
        let certificate = self.path("server.crt.pem");
        let extension_file = self.path("server.extensions");
        write_file(
            &extension_file,
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n\
             subjectAltName=DNS:server.keylo.test,IP:192.0.2.10\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid,issuer\n",
        );
        run_openssl(
            "generate server CSR",
            &[
                "req".to_owned(),
                "-new".to_owned(),
                "-newkey".to_owned(),
                "rsa:2048".to_owned(),
                "-nodes".to_owned(),
                "-sha256".to_owned(),
                "-subj".to_owned(),
                "/C=US/O=Keylo Test/CN=server.keylo.test".to_owned(),
                "-addext".to_owned(),
                "basicConstraints=critical,CA:FALSE".to_owned(),
                "-addext".to_owned(),
                "keyUsage=critical,digitalSignature,keyEncipherment".to_owned(),
                "-addext".to_owned(),
                "extendedKeyUsage=serverAuth".to_owned(),
                "-addext".to_owned(),
                "subjectAltName=DNS:server.keylo.test,IP:192.0.2.10".to_owned(),
                "-keyout".to_owned(),
                path_arg(&key),
                "-out".to_owned(),
                path_arg(&csr),
            ],
        );
        run_openssl(
            "sign server certificate",
            &[
                "x509".to_owned(),
                "-req".to_owned(),
                "-in".to_owned(),
                path_arg(&csr),
                "-CA".to_owned(),
                path_arg(intermediate_certificate),
                "-CAkey".to_owned(),
                path_arg(intermediate_key),
                "-CAcreateserial".to_owned(),
                "-days".to_owned(),
                "5".to_owned(),
                "-sha256".to_owned(),
                "-extfile".to_owned(),
                path_arg(&extension_file),
                "-out".to_owned(),
                path_arg(&certificate),
            ],
        );
        (certificate, key, csr)
    }

    fn convert_to_der(&self, name: &str, input: &Path) -> PathBuf {
        let output = self.path(name);
        let is_csr = input
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.contains(".csr."));
        let subcommand = if is_csr { "req" } else { "x509" };
        run_openssl(
            "convert public certificate or CSR to DER",
            &[
                subcommand.to_owned(),
                "-in".to_owned(),
                path_arg(input),
                "-outform".to_owned(),
                "DER".to_owned(),
                "-out".to_owned(),
                path_arg(&output),
            ],
        );
        output
    }
}

impl Drop for OpenSslFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL fixture path must be UTF-8")
        .to_owned()
}

fn write_file(path: &Path, contents: &str) {
    fs::write(path, contents).expect("OpenSSL extension file must be written");
}

/// Run OpenSSL without exposing command output or path-bearing arguments.
/// Missing OpenSSL and command failures are explicit test failures.
fn run_openssl(operation: &str, arguments: &[String]) {
    let status = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}

#[tokio::test]
#[ignore]
async fn external_openssl_ca_interoperates_with_private_ca_helpers() {
    yield_now().await;
    let fixture = OpenSslFixture::new();
    let (root_certificate, root_key) = fixture.generate_root();
    let intermediate_certificate = fixture.generate_intermediate(&root_certificate, &root_key);
    let intermediate_key = fixture.path("online-intermediate.key.pem");
    let (server_certificate, _server_key, server_csr) =
        fixture.generate_server(&intermediate_certificate, &intermediate_key);

    let root_der_path = fixture.convert_to_der("root.crt.der", &root_certificate);
    let intermediate_der_path =
        fixture.convert_to_der("online-intermediate.crt.der", &intermediate_certificate);
    let server_der_path = fixture.convert_to_der("server.crt.der", &server_certificate);
    let server_csr_der_path = fixture.convert_to_der("server.csr.der", &server_csr);

    run_openssl(
        "verify root to leaf chain",
        &[
            "verify".to_owned(),
            "-CAfile".to_owned(),
            path_arg(&root_certificate),
            "-untrusted".to_owned(),
            path_arg(&intermediate_certificate),
            path_arg(&server_certificate),
        ],
    );

    let csr_der = fs::read(server_csr_der_path).expect("server CSR DER must be readable");
    let (verified_csr, extensions) = verify_csr_and_extract_extensions(&csr_der)
        .expect("OpenSSL server CSR must pass proof-of-possession and extension parsing");
    assert!(verified_csr.subject().contains("server.keylo.test"));
    assert!(!verified_csr.public_key_sha256().is_empty());
    assert_eq!(extensions.dns_names(), &["server.keylo.test"]);
    assert_eq!(extensions.ip_addresses(), &["192.0.2.10"]);
    assert!(extensions.uri_sans().is_empty());
    assert_eq!(extensions.eku(), &["serverauth"]);
    assert_eq!(
        extensions.key_usage(),
        &["digitalsignature", "keyencipherment"]
    );
    assert!(!extensions
        .basic_constraints()
        .expect("CSR must include BasicConstraints")
        .is_ca());

    let server_policy =
        CertificateRequestPolicy::for_profile("example.test", "server", ProfileType::Server, 3_600);
    server_policy
        .validate_csr_extensions(&extensions)
        .expect("OpenSSL server CSR extensions must satisfy server profile policy");

    let root_der = fs::read(root_der_path).expect("root certificate DER must be readable");
    let intermediate_der =
        fs::read(intermediate_der_path).expect("intermediate certificate DER must be readable");
    let server_der = fs::read(server_der_path).expect("server certificate DER must be readable");
    let chain = [
        root_der.as_slice(),
        intermediate_der.as_slice(),
        server_der.as_slice(),
    ];
    let (remaining, leaf) = X509Certificate::from_der(&server_der)
        .expect("server certificate DER must parse for a deterministic validation time");
    assert!(
        remaining.is_empty(),
        "server certificate DER must be complete"
    );
    let validation_time = leaf.validity.not_before;
    let verified_chain = verify_certificate_chain_at(&chain, validation_time)
        .expect("OpenSSL root to intermediate to leaf chain must verify");
    assert_eq!(verified_chain.length(), 3);
    assert_eq!(verified_chain.root_sha256().len(), 64);
    assert_eq!(verified_chain.leaf_sha256().len(), 64);

    let verified_delivery = verify_certificate_delivery_for_request_at(
        &chain,
        verified_chain.leaf_sha256(),
        &verified_csr,
        validation_time,
    )
    .expect("OpenSSL leaf must bind to issued digest, subject and CSR SPKI");
    assert_eq!(
        verified_delivery.leaf_sha256(),
        verified_chain.leaf_sha256()
    );

    let artifact = verify_certificate_delivery_artifact_at(
        &chain,
        verified_chain.leaf_sha256(),
        &verified_csr,
        validation_time,
    )
    .expect("OpenSSL leaf must produce an owned public artifact");
    assert_eq!(artifact.chain_der().len(), 3);
    assert_eq!(artifact.chain_der()[2], server_der.as_slice());
}
