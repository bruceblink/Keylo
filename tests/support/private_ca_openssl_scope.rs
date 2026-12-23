use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use keylo::private_ca_signer::CertificateSignRequest;
use tokio::{
    process::{Child, Command},
    time::{sleep, Instant},
};
use uuid::Uuid;

pub struct OpenSslFixture {
    directory: PathBuf,
}

impl OpenSslFixture {
    pub fn new() -> Self {
        let directory = PathBuf::from("/tmp").join(format!(
            "keylo-scope-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir(&directory).expect("temporary fixture directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("temporary fixture directory must be private");
        Self { directory }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    pub fn generate_root(&self) -> (PathBuf, PathBuf) {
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

    pub fn generate_intermediate(&self, root_certificate: &Path, root_key: &Path) -> PathBuf {
        let key = self.path("intermediate.key.pem");
        let csr = self.path("intermediate.csr.pem");
        let certificate = self.path("intermediate.crt.pem");
        let extensions = self.path("intermediate.extensions");
        fs::write(
            &extensions,
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )
        .expect("intermediate extensions must be written");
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
                "/C=US/O=Keylo Test/CN=Keylo Test Intermediate",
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

    pub fn generate_leaf_csr_der(&self) -> PathBuf {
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
                "/C=US/O=Keylo Test/CN=keylo-scope-fixture.example.test",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-addext",
                "subjectAltName=DNS:keylo-scope-fixture.example.test,IP:192.0.2.10",
                "-keyout",
                &path_arg(&key),
                "-out",
                &path_arg(&csr),
            ],
        );
        self.convert_to_der("leaf.csr.der", &csr, true)
    }

    pub fn convert_to_der(&self, name: &str, input: &Path, csr: bool) -> PathBuf {
        let output = self.path(name);
        run_openssl(
            "convert public material to DER",
            vec![
                if csr { "req" } else { "x509" },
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

pub struct SpawnedSigner {
    pub process: Option<Child>,
    pub socket_path: PathBuf,
}

impl SpawnedSigner {
    pub async fn start(
        socket_path: &Path,
        csr: &Path,
        issuer_certificate: &Path,
        issuer_key: &Path,
        request: &CertificateSignRequest,
        output_der: &Path,
    ) -> io::Result<Self> {
        let mut process = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_signer_process"))
            .arg(socket_path)
            .arg(csr)
            .arg(issuer_certificate)
            .arg(issuer_key)
            .arg(request.trust_domain())
            .arg(request.profile_id())
            .arg(request.order_id())
            .arg(output_der)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Err(error) = wait_for_socket(&mut process, socket_path).await {
            let _ = process.start_kill();
            let output = process.wait_with_output().await.ok();
            let stderr = output
                .as_ref()
                .map(|value| String::from_utf8_lossy(&value.stderr).into_owned())
                .unwrap_or_default();
            return Err(io::Error::other(format!(
                "OpenSSL signer did not publish its socket: {error}; stderr: {stderr}"
            )));
        }
        Ok(Self {
            process: Some(process),
            socket_path: socket_path.to_owned(),
        })
    }
}

impl Drop for SpawnedSigner {
    fn drop(&mut self) {
        if let Some(process) = self.process.as_mut() {
            let _ = process.start_kill();
        }
    }
}

async fn wait_for_socket(process: &mut Child, path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            return Err(io::Error::other(format!(
                "OpenSSL signer exited before binding socket: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "OpenSSL signer socket did not appear",
            ));
        }
        sleep(Duration::from_millis(10)).await;
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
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
