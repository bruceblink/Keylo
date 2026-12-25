#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_csr_source::{
        RenewalCsrSourceBinding, RenewalCsrSourceClient, RenewalCsrSourceError,
        RenewalCsrSourceResponse, MAX_RENEWAL_CSR_SOURCE_FRAME_BYTES,
    },
    private_ca_signer_ipc::bind_private_socket,
};
use uuid::Uuid;

// Run as a separate process to exercise kernel peer credentials and framed I/O.
#[tokio::test]
async fn source_process() {
    let Some(socket) = std::env::var_os("KEYLO_TEST_CSR_SOCKET") else {
        return;
    };
    let listener = bind_private_socket(Path::new(&socket)).unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let mut stream = stream.into_std().unwrap();
    stream.set_nonblocking(false).unwrap();
    let mut header = [0; 4];
    if stream.read_exact(&mut header).is_err() {
        return;
    }
    let length = u32::from_be_bytes(header) as usize;
    assert!(length <= MAX_RENEWAL_CSR_SOURCE_FRAME_BYTES);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).unwrap();
    let mut binding: RenewalCsrSourceBinding = serde_json::from_slice(&bytes).unwrap();
    let mode = std::env::var("KEYLO_TEST_CSR_MODE").unwrap();
    if mode == "timeout" {
        std::thread::sleep(Duration::from_millis(500));
        return;
    }
    if mode == "oversize" {
        stream
            .write_all(&((MAX_RENEWAL_CSR_SOURCE_FRAME_BYTES + 1) as u32).to_be_bytes())
            .unwrap();
        return;
    }
    let mut csr = fs::read(std::env::var_os("KEYLO_TEST_CSR_FILE").unwrap()).unwrap();
    if mode == "binding" {
        binding.profile_id.push_str("-other");
    }
    if mode == "invalid" {
        *csr.last_mut().unwrap() ^= 1;
    }
    let response = RenewalCsrSourceResponse {
        binding,
        csr_der_base64: STANDARD.encode(csr),
    };
    let bytes = serde_json::to_vec(&response).unwrap();
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&bytes).unwrap();
}

struct SourceProcess {
    child: Child,
    directory: PathBuf,
}

impl Drop for SourceProcess {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

impl SourceProcess {
    // The fixture has a finite response (including the deliberate 500 ms
    // timeout case). Let it exit normally so the instrumented child can flush
    // its raw LLVM profile; killing a child during that write corrupts it.
    // Keep Drop as the emergency kill/reap path when a test panics or hangs.
    fn wait_for_success(&mut self, mode: &str) {
        let pid = self.child.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().expect("poll CSR source fixture") {
                assert!(
                    status.success(),
                    "CSR source fixture {mode} ({pid}) exited: {status}"
                );
                eprintln!("CSR source fixture {mode} ({pid}) exited: {status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "CSR source fixture {mode} ({pid}) did not exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn start(csr: &[u8], mode: &str) -> (Self, PathBuf) {
        let directory = Path::new("/tmp").join(format!("keylo-csr-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.join("source.sock");
        let csr_file = directory.join("request.der");
        fs::write(&csr_file, csr).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "source_process", "--nocapture"])
            .env("KEYLO_TEST_CSR_SOCKET", &socket)
            .env("KEYLO_TEST_CSR_FILE", csr_file)
            .env("KEYLO_TEST_CSR_MODE", mode)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut process = Self { child, directory };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            assert!(process.child.try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        (process, socket)
    }
}

fn generate_csr() -> Vec<u8> {
    let result = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "/dev/null",
            "-outform",
            "DER",
            "-subj",
            "/CN=server.keylo.test",
            "-addext",
            "subjectAltName=DNS:server.keylo.test",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "openssl CSR generation failed");
    result.stdout
}

#[tokio::test]
async fn source_process_requires_uid_binding_signature_policy_and_bounded_io() {
    let csr = generate_csr();
    let (verified, extensions) = verify_csr_and_extract_extensions(&csr).unwrap();
    let binding = RenewalCsrSourceBinding {
        task_id: "task-1".into(),
        source_certificate_id: "certificate-1".into(),
        tenant_id: None,
        organization_id: None,
        trust_domain_id: "domain-1".into(),
        issuer_provider_id: "issuer-1".into(),
        profile_id: "server".into(),
        subject: verified.subject().into(),
    };
    let policy =
        CertificateRequestPolicy::for_profile("keylo.test", "server", ProfileType::Server, 3600);
    let uid = unsafe { libc::geteuid() };
    for mode in [
        "valid", "uid", "binding", "invalid", "oversize", "timeout", "policy", "profile",
    ] {
        let (mut process, socket) = SourceProcess::start(&csr, mode);
        let client = RenewalCsrSourceClient::new(
            socket,
            if mode == "uid" {
                uid.wrapping_add(1)
            } else {
                uid
            },
            if mode == "timeout" {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(5)
            },
        );
        let mut approved = extensions.clone();
        if mode == "policy" {
            approved.dns_names.push("other.keylo.test".into());
        }
        let selected_policy = if mode == "profile" {
            CertificateRequestPolicy::for_profile(
                "keylo.test",
                "server",
                ProfileType::Machine,
                3600,
            )
        } else {
            policy.clone()
        };
        let result = client
            .fetch(&binding, &selected_policy, &approved, None)
            .await;
        match mode {
            "valid" => assert_eq!(result.unwrap().request, verified),
            "uid" => assert!(matches!(result, Err(RenewalCsrSourceError::PeerIdentity))),
            "binding" => assert!(matches!(result, Err(RenewalCsrSourceError::Binding))),
            "invalid" => assert!(matches!(result, Err(RenewalCsrSourceError::Csr))),
            "policy" | "profile" => assert!(matches!(result, Err(RenewalCsrSourceError::Policy))),
            "oversize" => assert!(matches!(result, Err(RenewalCsrSourceError::Transport))),
            "timeout" => assert!(matches!(result, Err(RenewalCsrSourceError::Timeout))),
            _ => unreachable!(),
        }
        process.wait_for_success(mode);
    }
}
