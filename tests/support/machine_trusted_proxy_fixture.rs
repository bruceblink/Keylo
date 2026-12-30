//! Temporary CA and process helpers for real proxy TLS acceptance.

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub struct Fixture(pub PathBuf);

impl Fixture {
    pub fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("keylo-proxy-{}", Uuid::new_v4().simple()));
        fs::create_dir(&dir)?;
        Ok(Self(dir))
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn openssl(&self, args: &[&str]) -> Result<Vec<u8>> {
        let output = Command::new("openssl")
            .current_dir(&self.0)
            .args(args)
            .stderr(Stdio::piped())
            .output()?;
        ensure!(output.status.success(), "OpenSSL fixture command failed");
        Ok(output.stdout)
    }

    pub fn ca(&self, name: &str) -> Result<()> {
        self.ca_with_path_length(name, 1)
    }

    pub fn ca_with_path_length(&self, name: &str, path_length: u8) -> Result<()> {
        self.openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            &format!("/CN={name} CA"),
            "-addext",
            &format!("basicConstraints=critical,CA:TRUE,pathlen:{path_length}"),
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            &format!("{name}-ca.key"),
            "-out",
            &format!("{name}-ca.pem"),
        ])?;
        Ok(())
    }

    /// Issue a test intermediate CA under the named fixture CA.
    pub fn intermediate_ca(&self, name: &str, issuer: &str, path_length: u8) -> Result<()> {
        let certificate = format!("{name}-ca");
        let extensions = format!("{certificate}.ext");
        fs::write(
            self.path(&extensions),
            format!(
                "basicConstraints=critical,CA:TRUE,pathlen:{path_length}\n\
                 keyUsage=critical,keyCertSign,cRLSign\n\
                 subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
            ),
        )?;
        self.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            &format!("/CN={name} CA"),
            "-keyout",
            &format!("{certificate}.key"),
            "-out",
            &format!("{certificate}.csr"),
        ])?;
        self.openssl(&[
            "x509",
            "-req",
            "-in",
            &format!("{certificate}.csr"),
            "-CA",
            &format!("{issuer}-ca.pem"),
            "-CAkey",
            &format!("{issuer}-ca.key"),
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            &extensions,
            "-out",
            &format!("{certificate}.pem"),
        ])?;
        Ok(())
    }

    pub fn leaf(&self, name: &str, ca: &str, eku: &str, san: &str) -> Result<()> {
        let ext = format!("{name}.ext");
        fs::write(
            self.path(&ext),
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                 extendedKeyUsage={eku}\nsubjectAltName={san}\n\
                 subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
            ),
        )?;
        self.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.csr"),
        ])?;
        self.openssl(&[
            "x509",
            "-req",
            "-in",
            &format!("{name}.csr"),
            "-CA",
            &format!("{ca}-ca.pem"),
            "-CAkey",
            &format!("{ca}-ca.key"),
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            &ext,
            "-out",
            &format!("{name}.pem"),
        ])?;
        Ok(())
    }

    pub fn der(&self, name: &str) -> Result<Vec<u8>> {
        self.openssl(&["x509", "-in", &format!("{name}.pem"), "-outform", "DER"])
    }

    pub fn fingerprint(&self, name: &str) -> Result<String> {
        Ok(hex::encode(Sha256::digest(self.der(name)?)))
    }

    pub fn header(&self, name: &str) -> Result<String> {
        Ok(format!(":{}:", STANDARD.encode(self.der(name)?)))
    }

    pub fn request(
        &self,
        port: u16,
        client: Option<&str>,
        path: &str,
        headers: &[(&str, String)],
    ) -> Result<Option<u16>> {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/machine_trusted_proxy/client.py");
        let mut child = Command::new("python3")
            .arg(script)
            .arg(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let payload =
            serde_json::json!({ "port": port, "client": client, "path": path, "headers": headers });
        child
            .stdin
            .take()
            .context("client stdin")?
            .write_all(&serde_json::to_vec(&payload)?)?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(Some(std::str::from_utf8(&output.stdout)?.trim().parse()?))
    }

    /// Open a TLS connection and pause between two requests on that connection.
    pub fn start_persistent_request(&self, port: u16, path: &str) -> Result<Child> {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/machine_trusted_proxy/client.py");
        let mut child = Command::new("python3")
            .arg(script)
            .arg(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let payload = serde_json::json!({ "port": port, "client": "proxy", "path": path,
            "headers": [["Client-Cert", "bad"]], "pause": true });
        child
            .stdin
            .take()
            .context("client stdin")?
            .write_all(&serde_json::to_vec(&payload)?)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.path("client-ready").exists() {
            ensure!(
                child.try_wait()?.is_none() && Instant::now() < deadline,
                "persistent client startup failed"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(child)
    }

    pub fn start_proxy(&self, origin_port: u16) -> Result<ProxyProcess> {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/machine_trusted_proxy/proxy.py");
        let child = Command::new("python3")
            .arg(script)
            .arg(&self.0)
            .arg(origin_port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut proxy = ProxyProcess { child, port: 0 };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.path("proxy-port").exists() {
            ensure!(
                proxy.child.try_wait()?.is_none() && Instant::now() < deadline,
                "proxy startup failed"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        proxy.port = fs::read_to_string(self.path("proxy-port"))?
            .parse()
            .context("proxy port")?;
        Ok(proxy)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct ProxyProcess {
    child: Child,
    pub port: u16,
}
impl Drop for ProxyProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
