//! Disposable OpenSSL CA for public ACME certificate verification tests.

use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Stdio},
};
use uuid::Uuid;

pub(crate) struct TestCa {
    directory: PathBuf,
    socket_directory: PathBuf,
    socket_path: PathBuf,
}

impl TestCa {
    pub(crate) fn new() -> Result<Self> {
        let id = Uuid::new_v4().simple().to_string();
        let directory = std::env::temp_dir().join(format!("klo-acme-cert-{id}"));
        // Use a short canonical temp root on both Linux and macOS.
        let socket_directory =
            fs::canonicalize("/tmp")?.join(format!("ka-{}-{id}", std::process::id()));
        let socket_path = socket_directory.join("signer.sock");
        let crl_signer_socket = socket_directory.join("crl-signer.sock");
        ensure!(socket_path.as_os_str().len() < 100);
        ensure!(crl_signer_socket.as_os_str().len() < 100);
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&socket_directory) {
            let _ = fs::remove_dir(&directory);
            return Err(error).context("create private signer socket directory");
        }
        let ca = Self {
            directory,
            socket_directory,
            socket_path,
        };
        ensure!(ca.socket_path().is_absolute());
        ca.openssl(&[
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
            "/CN=Test Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:2",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "root.key",
            "-out",
            "root.pem",
        ])?;
        fs::write(
            ca.directory.join("issuer.ext"),
            "basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
        )?;
        ca.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=Test Issuer",
            "-keyout",
            "issuer.key",
            "-out",
            "issuer.csr",
        ])?;
        ca.openssl(&[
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
        ])?;
        ca.openssl(&[
            "x509", "-in", "root.pem", "-outform", "DER", "-out", "root.der",
        ])?;
        ca.openssl(&[
            "x509",
            "-in",
            "issuer.pem",
            "-outform",
            "DER",
            "-out",
            "issuer.der",
        ])?;
        ensure!(ca.root_sha256()?.len() == 64);
        let (_, _, issuer_certificate, issuer_key) = ca.issuer_provider_files();
        ensure!(issuer_certificate.is_file() && issuer_key.is_file());
        Ok(ca)
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    pub(crate) fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    pub(crate) fn root_sha256(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(fs::read(
            self.path("root.der"),
        )?)))
    }

    pub(crate) fn issuer_provider_files(&self) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        (
            self.path("root.der"),
            self.path("issuer.der"),
            self.path("issuer.pem"),
            self.path("issuer.key"),
        )
    }

    #[allow(dead_code)] // Used by the independent C1 certificate-artifact integration target.
    pub(crate) fn sign(&self, csr: &[u8], extensions: &str, days: &str) -> Result<Vec<Vec<u8>>> {
        self.sign_from(csr, extensions, days, "issuer", &["root.der", "issuer.der"])
    }

    #[allow(dead_code)] // Used by the independent C1 certificate-artifact integration target.
    pub(crate) fn sign_direct(&self, csr: &[u8], extensions: &str) -> Result<Vec<Vec<u8>>> {
        self.sign_from(csr, extensions, "1", "root", &["root.der"])
    }

    #[allow(dead_code)] // Used by the independent C1 certificate-artifact integration target.
    pub(crate) fn sign_with_subissuer(&self, csr: &[u8], extensions: &str) -> Result<Vec<Vec<u8>>> {
        self.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=Test Subissuer",
            "-keyout",
            "subissuer.key",
            "-out",
            "subissuer.csr",
        ])?;
        fs::write(
            self.directory.join("subissuer.ext"),
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
        )?;
        self.openssl(&[
            "x509",
            "-req",
            "-in",
            "subissuer.csr",
            "-CA",
            "issuer.pem",
            "-CAkey",
            "issuer.key",
            "-set_serial",
            "4",
            "-days",
            "5",
            "-sha256",
            "-extfile",
            "subissuer.ext",
            "-out",
            "subissuer.pem",
        ])?;
        self.openssl(&[
            "x509",
            "-in",
            "subissuer.pem",
            "-outform",
            "DER",
            "-out",
            "subissuer.der",
        ])?;
        self.sign_from(
            csr,
            extensions,
            "1",
            "subissuer",
            &["root.der", "issuer.der", "subissuer.der"],
        )
    }

    #[allow(dead_code)] // Used by the independent C1 certificate-artifact integration target.
    fn sign_from(
        &self,
        csr: &[u8],
        extensions: &str,
        days: &str,
        issuer: &str,
        chain: &[&str],
    ) -> Result<Vec<Vec<u8>>> {
        fs::write(self.directory.join("leaf.csr.der"), csr)?;
        self.openssl(&[
            "req",
            "-inform",
            "DER",
            "-in",
            "leaf.csr.der",
            "-out",
            "leaf.csr.pem",
        ])?;
        fs::write(self.directory.join("leaf.ext"), extensions)?;
        let issuer_cert = format!("{issuer}.pem");
        let issuer_key = format!("{issuer}.key");
        if days == "-1" {
            self.sign_expired(&issuer_cert, &issuer_key, extensions)?;
        } else {
            self.openssl(&[
                "x509",
                "-req",
                "-in",
                "leaf.csr.pem",
                "-CA",
                &issuer_cert,
                "-CAkey",
                &issuer_key,
                "-set_serial",
                "3",
                "-days",
                days,
                "-sha256",
                "-extfile",
                "leaf.ext",
                "-outform",
                "DER",
                "-out",
                "leaf.der",
            ])?;
        }
        chain
            .iter()
            .copied()
            .chain(["leaf.der"])
            .map(|name| fs::read(self.directory.join(name)).context("read public DER"))
            .collect()
    }

    #[allow(dead_code)] // Used by the independent C1 certificate-artifact integration target.
    fn sign_expired(&self, issuer_cert: &str, issuer_key: &str, extensions: &str) -> Result<()> {
        fs::write(self.directory.join("index"), "")?;
        fs::write(self.directory.join("serial"), "03\n")?;
        fs::write(
            self.directory.join("ca.cnf"),
            "[ca]\ndefault_ca=local\n[local]\ndatabase=./index\nserial=./serial\nnew_certs_dir=.\ndefault_md=sha256\npolicy=policy\n[policy]\ncommonName=optional\n",
        )?;
        fs::write(
            self.directory.join("expired.ext"),
            format!("[leaf_ext]\n{extensions}"),
        )?;
        self.openssl(&[
            "ca",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-cert",
            issuer_cert,
            "-keyfile",
            issuer_key,
            "-in",
            "leaf.csr.pem",
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20210101000000Z",
            "-extfile",
            "expired.ext",
            "-extensions",
            "leaf_ext",
            "-out",
            "expired.pem",
        ])?;
        self.openssl(&[
            "x509",
            "-in",
            "expired.pem",
            "-outform",
            "DER",
            "-out",
            "leaf.der",
        ])
    }

    #[allow(dead_code)] // Used by the independent C1 certificate-artifact integration target.
    pub(crate) fn verify_pem(&self, pem: &[u8]) -> Result<()> {
        fs::write(self.directory.join("chain.pem"), pem)?;
        self.openssl(&[
            "verify",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "issuer.pem",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "api.example.test",
            "chain.pem",
        ])
    }

    fn openssl(&self, args: &[&str]) -> Result<()> {
        let status = Command::new("openssl")
            .args(args)
            .current_dir(&self.directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("run OpenSSL")?;
        ensure!(status.success(), "OpenSSL {} failed: {status}", args[0]);
        Ok(())
    }
}

impl Drop for TestCa {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
        let crl_signer_socket = self.socket_directory.join("crl-signer.sock");
        let crl_signer_pem = crl_signer_socket.with_extension("crl.pem");
        let crl_signer_der = crl_signer_socket.with_extension("crl.der");
        let _ = fs::remove_file(crl_signer_socket);
        let _ = fs::remove_file(crl_signer_pem);
        let _ = fs::remove_file(crl_signer_der);
        let _ = fs::remove_dir(&self.socket_directory);
        let _ = fs::remove_dir_all(&self.directory);
    }
}
