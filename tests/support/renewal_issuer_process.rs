//! Independent test CA process with persistent renewal result storage.

use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{ensure, Context, Result};
use keylo::{
    private_ca_policy::CertificateRequestPolicy,
    private_ca_renewal_issuer::{
        serve_renewal_issuer_one_for_user, DurableRenewalIssuer, RenewalCertificateAuthority,
        RenewalIssuerConfiguration, RenewalIssuerPolicy,
    },
    private_ca_signer::SignerBoundaryError,
    private_ca_signer_ipc::bind_private_socket,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) struct TestRenewalCa {
    directory: PathBuf,
    root: String,
}

impl TestRenewalCa {
    pub(crate) fn new() -> Result<Self> {
        let directory = PathBuf::from("/tmp").join(format!("kr-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(directory.join("store"))?;
        run_openssl(
            &directory,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-sha256",
                "-days",
                "7",
                "-subj",
                "/CN=Renewal Test Root",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:1",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                "root.key",
                "-out",
                "root.pem",
            ],
        )?;
        run_openssl(
            &directory,
            &[
                "x509", "-in", "root.pem", "-outform", "DER", "-out", "root.der",
            ],
        )?;
        run_openssl(
            &directory,
            &[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-sha256",
                "-subj",
                "/CN=Renewal Test Issuer",
                "-keyout",
                "issuer.key",
                "-out",
                "issuer.csr",
            ],
        )?;
        fs::write(directory.join("issuer.ext"), "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")?;
        run_openssl(
            &directory,
            &[
                "x509",
                "-req",
                "-in",
                "issuer.csr",
                "-CA",
                "root.pem",
                "-CAkey",
                "root.key",
                "-set_serial",
                "2",
                "-days",
                "6",
                "-sha256",
                "-extfile",
                "issuer.ext",
                "-out",
                "issuer.pem",
            ],
        )?;
        run_openssl(
            &directory,
            &[
                "x509",
                "-in",
                "issuer.pem",
                "-outform",
                "DER",
                "-out",
                "issuer.der",
            ],
        )?;
        let root = hex::encode(Sha256::digest(fs::read(directory.join("root.der"))?));
        Ok(Self { directory, root })
    }

    pub(crate) fn root_sha256(&self) -> &str {
        &self.root
    }
    pub(crate) fn socket_path(&self) -> PathBuf {
        self.directory.join("issuer.sock")
    }
    pub(crate) fn sign_count(&self) -> Result<usize> {
        match fs::read_to_string(self.directory.join("sign-count")) {
            Ok(count) => Ok(count.lines().count()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn start(
        &self,
        policy: &RenewalIssuerPolicy,
        delay_ms: u64,
    ) -> Result<TestRenewalProcess> {
        self.start_named(policy, delay_ms, "issuer.sock")
    }

    pub(crate) fn start_named(
        &self,
        policy: &RenewalIssuerPolicy,
        delay_ms: u64,
        socket_name: &str,
    ) -> Result<TestRenewalProcess> {
        let id = policy.identity();
        let p = policy.policy();
        let config = json!({
            "order_id": id.order_id, "source_certificate_id": id.source_certificate_id,
            "tenant_id": id.tenant_id, "organization_id": id.organization_id,
            "trust_domain_id": id.trust_domain_id, "profile_id": id.profile_id,
            "issuer_provider_id": id.issuer_provider_id, "trusted_root_sha256": id.trusted_root_sha256,
            "request_sha256": id.request_sha256, "policy_sha256": id.policy_sha256,
            "domain": p.trust_domain, "profile_type": p.profile_type.as_str(),
            "max_validity": p.max_validity_seconds, "allow_wildcard": p.allow_wildcard,
            "spiffe": policy.expected_spiffe_uri(), "validity": policy.validity_seconds(),
            "delay_ms": delay_ms,
        });
        fs::write(
            self.directory.join("config.json"),
            serde_json::to_vec(&config)?,
        )?;
        let socket = self.directory.join(socket_name);
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "renewal_issuer_process::issuer_process",
                "--nocapture",
            ])
            .env("KEYLO_TEST_RENEWAL_ISSUER_DIR", &self.directory)
            .env("KEYLO_TEST_RENEWAL_ISSUER_SOCKET", &socket)
            .stdout(Stdio::null())
            .spawn()?;
        let mut process = TestRenewalProcess {
            child,
            socket: socket.clone(),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            ensure!(
                process.child.try_wait()?.is_none(),
                "issuer exited before binding"
            );
            ensure!(Instant::now() < deadline, "issuer startup timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(process)
    }
}

impl Drop for TestRenewalCa {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

pub(crate) struct TestRenewalProcess {
    child: Child,
    socket: PathBuf,
}

impl Drop for TestRenewalProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.socket);
    }
}

struct TestAuthority {
    directory: PathBuf,
    root: String,
    delay_ms: u64,
}

impl RenewalCertificateAuthority for TestAuthority {
    fn root_sha256(&self) -> &str {
        &self.root
    }

    fn sign(
        &self,
        policy: &RenewalIssuerPolicy,
        csr: &[u8],
    ) -> Result<Vec<Vec<u8>>, SignerBoundaryError> {
        let sign = || -> Result<Vec<Vec<u8>>> {
            std::thread::sleep(Duration::from_millis(self.delay_ms));
            let serial = hex::encode(Sha256::digest(policy.identity().order_id.as_bytes()));
            let base = Uuid::new_v4().simple().to_string();
            let csr_file = format!("{base}.csr");
            let leaf_file = format!("{base}.der");
            fs::write(self.directory.join(&csr_file), csr)?;
            let days = (policy.validity_seconds() / 86400).max(1).to_string();
            let serial = format!("0x{}", &serial[..32]);
            run_openssl(
                &self.directory,
                &[
                    "x509",
                    "-req",
                    "-inform",
                    "DER",
                    "-in",
                    &csr_file,
                    "-CA",
                    "issuer.pem",
                    "-CAkey",
                    "issuer.key",
                    "-set_serial",
                    &serial,
                    "-days",
                    &days,
                    "-sha256",
                    "-copy_extensions",
                    "copy",
                    "-outform",
                    "DER",
                    "-out",
                    &leaf_file,
                ],
            )?;
            use std::io::Write;
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.directory.join("sign-count"))?
                .write_all(b"signed\n")?;
            Ok(vec![
                fs::read(self.directory.join("root.der"))?,
                fs::read(self.directory.join("issuer.der"))?,
                fs::read(self.directory.join(leaf_file))?,
            ])
        };
        sign().map_err(|_| SignerBoundaryError::Unavailable)
    }
}

fn run_openssl(directory: &Path, args: &[&str]) -> Result<()> {
    let result = Command::new("openssl")
        .current_dir(directory)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(result.success(), "test OpenSSL command failed");
    Ok(())
}

fn parse_policy(config: &Value) -> Result<RenewalIssuerConfiguration> {
    let string = |key: &str| {
        config[key]
            .as_str()
            .map(str::to_owned)
            .context("missing config")
    };
    let policy = CertificateRequestPolicy::new(
        string("domain")?,
        string("profile_id")?,
        string("profile_type")?
            .parse()
            .map_err(|_| anyhow::anyhow!("profile"))?,
        config["max_validity"].as_u64().context("validity")?,
        config["allow_wildcard"].as_bool().context("wildcard")?,
    );
    Ok(RenewalIssuerConfiguration {
        tenant_id: config["tenant_id"].as_str().map(str::to_owned),
        organization_id: config["organization_id"].as_str().map(str::to_owned),
        trust_domain_id: string("trust_domain_id")?,
        issuer_provider_id: string("issuer_provider_id")?,
        trusted_root_sha256: string("trusted_root_sha256")?,
        policy,
        expected_spiffe_uri: config["spiffe"].as_str().map(str::to_owned),
        validity_seconds: config["validity"].as_u64().context("validity")?,
    })
}

// Invoked by the test binary in a separate process. Normal test runs return immediately.
#[test]
fn issuer_process() {
    let Some(directory) = std::env::var_os("KEYLO_TEST_RENEWAL_ISSUER_DIR") else {
        return;
    };
    let directory = PathBuf::from(directory);
    let config: Value =
        serde_json::from_slice(&fs::read(directory.join("config.json")).unwrap()).unwrap();
    let policy = std::sync::Arc::new(parse_policy(&config).unwrap());
    let authority = TestAuthority {
        root: hex::encode(Sha256::digest(
            fs::read(directory.join("root.der")).unwrap(),
        )),
        directory: directory.clone(),
        delay_ms: config["delay_ms"].as_u64().unwrap(),
    };
    let issuer = std::sync::Arc::new(
        DurableRenewalIssuer::open(directory.join("store"), std::sync::Arc::new(authority))
            .unwrap(),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let socket = PathBuf::from(std::env::var_os("KEYLO_TEST_RENEWAL_ISSUER_SOCKET").unwrap());
        let listener = std::sync::Arc::new(bind_private_socket(&socket).unwrap());
        let uid = unsafe { libc::geteuid() };
        for _ in 0..8 {
            let listener = listener.clone();
            let policy = policy.clone();
            let issuer = issuer.clone();
            tokio::spawn(async move {
                loop {
                    let _ =
                        serve_renewal_issuer_one_for_user(&listener, policy.as_ref(), &issuer, uid)
                            .await;
                }
            });
        }
        std::future::pending::<()>().await;
    });
}
