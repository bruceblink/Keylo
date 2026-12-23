#![cfg(unix)]

//! Ignored acceptance for a real OpenSSL signer child process.
//!
//! The child receives paths inside a private temporary directory. It reads the
//! intermediate key and CSR, generates a leaf DER with OpenSSL, and returns
//! only serial and DER SHA-256 metadata over the existing Unix IPC boundary.

use keylo::{
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_for_request_extensions_at,
        verify_certificate_delivery_for_request_at,
    },
    private_ca_chain::verify_certificate_chain_at,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestAttributes, CertificateRequestPolicy, ProfileType},
    private_ca_signer::CertificateSignRequest,
    private_ca_signer_ipc::sign_once_with_timeout,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout, Instant},
};
use uuid::Uuid;
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};

struct OpenSslFixture {
    directory: PathBuf,
}

impl OpenSslFixture {
    fn new() -> Self {
        // Keep the socket path below the platform Unix-domain socket limit.
        let directory = PathBuf::from("/tmp").join(format!(
            "keylo-openssl-signer-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("temporary fixture directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("temporary fixture directory must be private");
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
            vec![
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "7",
                "-subj",
                "/C=US/O=Keylo Test/CN=Keylo Test Root CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:1",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&certificate),
            ],
        );
        (certificate, key)
    }

    fn generate_intermediate(&self, root_certificate: &Path, root_key: &Path) -> PathBuf {
        let key = self.path("intermediate.key.pem");
        let csr = self.path("intermediate.csr.pem");
        let certificate = self.path("intermediate.crt.pem");
        let extensions = self.path("intermediate.extensions");
        write_file(
            &extensions,
            "basicConstraints=critical,CA:TRUE,pathlen:0\n\
             keyUsage=critical,keyCertSign,cRLSign\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid,issuer\n",
        );
        run_openssl(
            "generate intermediate CSR",
            vec![
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                "/C=US/O=Keylo Test/CN=Keylo Test Online Intermediate",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&csr),
            ],
        );
        run_openssl(
            "sign intermediate certificate",
            vec![
                "x509",
                "-req",
                "-in",
                &path_arg(&csr),
                "-CA",
                &path_arg(root_certificate),
                "-CAkey",
                &path_arg(root_key),
                "-CAcreateserial",
                "-days",
                "6",
                "-sha256",
                "-extfile",
                &path_arg(&extensions),
                "-out",
                &path_arg(&certificate),
            ],
        );
        certificate
    }

    fn generate_leaf(&self) -> (PathBuf, PathBuf) {
        let key = self.path("leaf.key.pem");
        let csr = self.path("leaf.csr.pem");
        run_openssl(
            "generate leaf CSR",
            vec![
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                "/C=US/O=Keylo Test/CN=server.keylo.test",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-addext",
                "subjectAltName=DNS:server.keylo.test,IP:192.0.2.10",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&csr),
            ],
        );
        (key, csr)
    }

    fn convert_to_der(&self, name: &str, input: &Path, csr: bool) -> PathBuf {
        let output = self.path(name);
        let command = if csr { "req" } else { "x509" };
        run_openssl(
            "convert public material to DER",
            vec![
                command,
                "-in",
                &path_arg(input),
                "-outform",
                "DER",
                "-out",
                &path_arg(&output),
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
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
}

fn write_file(path: &Path, contents: &str) {
    fs::write(path, contents).expect("OpenSSL extension file must be written");
}

fn run_openssl(operation: &str, arguments: Vec<&str>) {
    let status = std::process::Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}

#[tokio::test]
#[ignore]
async fn real_openssl_signer_process_binds_metadata_to_leaf_artifact() {
    let fixture = OpenSslFixture::new();
    let (root_certificate, root_key) = fixture.generate_root();
    let intermediate_certificate = fixture.generate_intermediate(&root_certificate, &root_key);
    let intermediate_key = fixture.path("intermediate.key.pem");
    let (_leaf_key, leaf_csr) = fixture.generate_leaf();
    let root_der_path = fixture.convert_to_der("root.crt.der", &root_certificate, false);
    let intermediate_der_path =
        fixture.convert_to_der("intermediate.crt.der", &intermediate_certificate, false);
    let csr_der_path = fixture.convert_to_der("leaf.csr.der", &leaf_csr, true);
    let csr_der = fs::read(&csr_der_path).expect("leaf CSR DER must be readable");
    let (verified_csr, extensions) = verify_csr_and_extract_extensions(&csr_der)
        .expect("OpenSSL leaf CSR must pass proof-of-possession and extension parsing");
    let policy =
        CertificateRequestPolicy::for_profile("example.test", "server", ProfileType::Server, 3_600);
    policy
        .validate_csr_extensions(&extensions)
        .expect("CSR extensions must satisfy the server profile");
    let attributes = CertificateRequestAttributes::new(
        "order-openssl-process",
        verified_csr.subject(),
        verified_csr.public_key_sha256(),
        3_600,
    )
    .with_dns_names(extensions.dns_names().iter().cloned())
    .with_eku(extensions.eku().iter().cloned())
    .with_key_usage(extensions.key_usage().iter().cloned())
    .with_ca(false);
    let request = attributes
        .to_sign_request(&policy)
        .expect("policy must build the restricted signer request");

    let socket_path = fixture.path("signer.sock");
    let output_der_path = fixture.path("issued-leaf.der");
    let mut child = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_signer_process"))
        .arg(&socket_path)
        .arg(&csr_der_path)
        .arg(&intermediate_certificate)
        .arg(&intermediate_key)
        .arg(request.trust_domain())
        .arg(request.profile_id())
        .arg(request.order_id())
        .arg(&output_der_path)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("OpenSSL signer process must spawn");
    if let Err(error) = wait_for_socket(&mut child, &socket_path).await {
        let output = child
            .wait_with_output()
            .await
            .expect("OpenSSL signer process wait must succeed after startup failure");
        panic!(
            "OpenSSL signer process did not publish its socket: {error}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let result = sign_once_with_timeout(&socket_path, &request, Duration::from_secs(5))
        .await
        .expect("OpenSSL signer process must return metadata");
    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("OpenSSL signer process must exit promptly")
        .expect("OpenSSL signer process wait must succeed");
    assert!(
        output.status.success(),
        "OpenSSL signer process failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !socket_path.exists(),
        "signer socket must be removed on exit"
    );

    let root_der = fs::read(root_der_path).expect("root DER must be readable");
    let intermediate_der =
        fs::read(intermediate_der_path).expect("intermediate DER must be readable");
    let leaf_der = fs::read(&output_der_path).expect("OpenSSL leaf DER must be readable");
    let chain = [
        root_der.as_slice(),
        intermediate_der.as_slice(),
        leaf_der.as_slice(),
    ];
    let (remaining, leaf) = X509Certificate::from_der(&leaf_der).expect("leaf DER must parse");
    assert!(remaining.is_empty(), "leaf DER must be complete");
    assert_leaf_extensions_match_csr(&leaf, &extensions);
    let validation_time = leaf.validity.not_before;
    let verified_chain = verify_certificate_chain_at(&chain, validation_time)
        .expect("root to intermediate to OpenSSL leaf chain must verify");
    let expected_serial = leaf.tbs_certificate.raw_serial_as_string();
    let expected_digest = hex::encode(Sha256::digest(&leaf_der));
    assert_eq!(result.serial_number(), expected_serial);
    assert_eq!(result.certificate_sha256(), expected_digest);
    let delivery = verify_certificate_delivery_for_request_at(
        &chain,
        result.certificate_sha256(),
        &verified_csr,
        validation_time,
    )
    .expect("real OpenSSL leaf must bind to the verified CSR and metadata");
    assert_eq!(delivery.leaf_sha256(), verified_chain.leaf_sha256());
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &chain,
        result.certificate_sha256(),
        &verified_csr,
        &extensions,
        validation_time,
    )
    .expect("real OpenSSL chain must produce a public artifact");
    assert_eq!(artifact.chain_der()[2], leaf_der.as_slice());
    let mut mismatched_extensions = extensions.clone();
    mismatched_extensions.dns_names = vec!["different.keylo.test".to_owned()];
    let mismatch = verify_certificate_delivery_artifact_for_request_extensions_at(
        &chain,
        result.certificate_sha256(),
        &verified_csr,
        &mismatched_extensions,
        validation_time,
    )
    .expect_err("mismatched CSR extensions must not produce an artifact");
    assert_eq!(
        mismatch,
        keylo::private_ca_certificate_delivery::CertificateDeliveryError::LeafExtensionMismatch(
            "dns_names"
        )
    );
    assert_eq!(
        artifact
            .build_root_store()
            .expect("root store must build")
            .len(),
        1
    );
}

#[tokio::test]
#[ignore]
async fn real_openssl_signer_rejects_request_context_mismatch() {
    let fixture = OpenSslFixture::new();
    let (root_certificate, root_key) = fixture.generate_root();
    let intermediate_certificate = fixture.generate_intermediate(&root_certificate, &root_key);
    let intermediate_key = fixture.path("intermediate.key.pem");
    let (_leaf_key, leaf_csr) = fixture.generate_leaf();
    let csr_der_path = fixture.convert_to_der("context-leaf.csr.der", &leaf_csr, true);
    let csr_der = fs::read(&csr_der_path).expect("leaf CSR DER must be readable");
    let (verified_csr, _) = verify_csr_and_extract_extensions(&csr_der)
        .expect("context CSR must pass proof-of-possession validation");
    let expected_trust_domain = "example.test";
    let expected_profile_id = "server";
    let expected_order_id = "order-context-bound";
    let mismatches = [
        (
            "trust-domain",
            CertificateSignRequest::new(
                "other.test",
                expected_profile_id,
                expected_order_id,
                verified_csr.subject(),
                verified_csr.public_key_sha256(),
            )
            .expect("trust-domain mismatch request must validate"),
        ),
        (
            "profile",
            CertificateSignRequest::new(
                expected_trust_domain,
                "client",
                expected_order_id,
                verified_csr.subject(),
                verified_csr.public_key_sha256(),
            )
            .expect("profile mismatch request must validate"),
        ),
        (
            "order",
            CertificateSignRequest::new(
                expected_trust_domain,
                expected_profile_id,
                "other-order",
                verified_csr.subject(),
                verified_csr.public_key_sha256(),
            )
            .expect("order mismatch request must validate"),
        ),
    ];

    for (label, request) in mismatches {
        let socket_path = fixture.path(&format!("context-{label}.sock"));
        let output_der_path = fixture.path(&format!("context-{label}.der"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_signer_process"))
            .arg(&socket_path)
            .arg(&csr_der_path)
            .arg(&intermediate_certificate)
            .arg(&intermediate_key)
            .arg(expected_trust_domain)
            .arg(expected_profile_id)
            .arg(expected_order_id)
            .arg(&output_der_path)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("context signer process must spawn");
        wait_for_socket(&mut child, &socket_path)
            .await
            .expect("context signer socket must bind");
        let error = sign_once_with_timeout(&socket_path, &request, Duration::from_secs(5))
            .await
            .expect_err("mismatched request context must fail closed");
        assert!(error.to_string().starts_with("private_ca_signer_ipc_"));
        let output = timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .expect("context signer process must exit promptly")
            .expect("context signer process wait must succeed");
        assert!(
            !output.status.success(),
            "{label} mismatch must exit nonzero"
        );
        assert!(!socket_path.exists(), "{label} mismatch must clean socket");
        assert!(
            !output_der_path.exists(),
            "{label} mismatch must not generate a leaf"
        );
    }
}

fn assert_leaf_extensions_match_csr(
    leaf: &X509Certificate<'_>,
    requested: &keylo::private_ca_csr::CsrRequestedExtensions,
) {
    let san = leaf
        .subject_alternative_name()
        .expect("leaf SAN must parse")
        .expect("leaf SAN must be present");
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    for name in &san.value.general_names {
        match name {
            GeneralName::DNSName(value) => dns_names.push(value.to_ascii_lowercase()),
            GeneralName::IPAddress(value) => ip_addresses.push(ip_address(value)),
            other => panic!("unexpected leaf SAN: {other:?}"),
        }
    }
    assert_eq!(dns_names, requested.dns_names());
    assert_eq!(ip_addresses, requested.ip_addresses());

    let eku = leaf
        .extended_key_usage()
        .expect("leaf EKU must parse")
        .expect("leaf EKU must be present")
        .value;
    let actual_eku = [
        (eku.server_auth, "serverauth"),
        (eku.client_auth, "clientauth"),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name.to_owned()))
    .collect::<Vec<_>>();
    assert_eq!(actual_eku, requested.eku());

    let key_usage = leaf
        .key_usage()
        .expect("leaf key usage must parse")
        .expect("leaf key usage must be present")
        .value;
    let actual_key_usage = [
        (key_usage.digital_signature(), "digitalsignature"),
        (key_usage.non_repudiation(), "nonrepudiation"),
        (key_usage.key_encipherment(), "keyencipherment"),
        (key_usage.data_encipherment(), "dataencipherment"),
        (key_usage.key_agreement(), "keyagreement"),
        (key_usage.key_cert_sign(), "keycertsign"),
        (key_usage.crl_sign(), "crlsign"),
        (key_usage.encipher_only(), "encipheronly"),
        (key_usage.decipher_only(), "decipheronly"),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name.to_owned()))
    .collect::<Vec<_>>();
    assert_eq!(actual_key_usage, requested.key_usage());

    let basic_constraints = leaf
        .basic_constraints()
        .expect("leaf basic constraints must parse")
        .expect("leaf basic constraints must be present")
        .value;
    let requested_constraints = requested
        .basic_constraints()
        .expect("CSR basic constraints must be present");
    assert_eq!(basic_constraints.ca, requested_constraints.is_ca());
    assert_eq!(
        basic_constraints.path_len_constraint,
        requested_constraints.path_len_constraint()
    );
}

fn ip_address(value: &[u8]) -> String {
    match value {
        [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)).to_string(),
        [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] => IpAddr::V6(Ipv6Addr::new(
            u16::from_be_bytes([*a, *b]),
            u16::from_be_bytes([*c, *d]),
            u16::from_be_bytes([*e, *f]),
            u16::from_be_bytes([*g, *h]),
            u16::from_be_bytes([*i, *j]),
            u16::from_be_bytes([*k, *l]),
            u16::from_be_bytes([*m, *n]),
            u16::from_be_bytes([*o, *p]),
        ))
        .to_string(),
        other => panic!("unexpected IP SAN length: {}", other.len()),
    }
}

#[tokio::test]
#[ignore]
async fn real_openssl_signer_rejects_private_key_with_group_permissions() {
    let fixture = OpenSslFixture::new();
    let (root_certificate, root_key) = fixture.generate_root();
    let intermediate_certificate = fixture.generate_intermediate(&root_certificate, &root_key);
    let intermediate_key = fixture.path("intermediate.key.pem");
    fs::set_permissions(&intermediate_key, fs::Permissions::from_mode(0o640))
        .expect("private key permissions must be changed for the negative case");
    let (_leaf_key, leaf_csr) = fixture.generate_leaf();
    let csr_der_path = fixture.convert_to_der("leaf.csr.der", &leaf_csr, true);
    let output_der_path = fixture.path("issued-leaf.der");
    let socket_path = fixture.path("signer.sock");
    let child = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_signer_process"))
        .arg(&socket_path)
        .arg(&csr_der_path)
        .arg(&intermediate_certificate)
        .arg(&intermediate_key)
        .arg("example.test")
        .arg("server")
        .arg("order-private-key-permission")
        .arg(&output_der_path)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("OpenSSL signer process must spawn");
    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("permission rejection process must exit promptly")
        .expect("permission rejection process wait must succeed");
    assert!(
        !output.status.success(),
        "open private key must fail closed"
    );
    assert!(
        !socket_path.exists(),
        "rejected signer must not bind a socket"
    );
    assert!(
        !output_der_path.exists(),
        "rejected signer must not issue a leaf"
    );
}

async fn wait_for_socket(process: &mut Child, path: &Path) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            return Err(std::io::Error::other(format!(
                "OpenSSL signer exited before binding socket: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "OpenSSL signer socket did not appear",
            ));
        }
        sleep(Duration::from_millis(10)).await;
    }
}
