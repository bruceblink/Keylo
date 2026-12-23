use anyhow::{ensure, Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;

pub(crate) struct TestDirectory {
    pub(crate) path: PathBuf,
}

pub(crate) struct CertificateAuthority {
    pub(crate) certificate: PathBuf,
    private_key: PathBuf,
}

impl TestDirectory {
    pub(crate) fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("keylo-t7-tls-{}", Uuid::new_v4().simple()));
        fs::create_dir(&path).context("create isolated TLS fixture directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .context("restrict isolated TLS fixture directory")?;
        }
        Ok(Self { path })
    }

    pub(crate) fn create_ca(&self, name: &str) -> Result<CertificateAuthority> {
        let certificate = self.path.join(format!("{name}-root.pem"));
        let private_key = self.path.join(format!("{name}-root-key.pem"));
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            &format!("/CN=Keylo T7 test {name} root"),
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path_arg(&private_key)?,
            "-out",
            path_arg(&certificate)?,
        ])?;
        Ok(CertificateAuthority {
            certificate,
            private_key,
        })
    }

    pub(crate) fn create_leaf(
        &self,
        name: &str,
        ca: &CertificateAuthority,
        eku: &str,
        san: &str,
    ) -> Result<(PathBuf, PathBuf)> {
        let certificate = self.path.join(format!("{name}.pem"));
        let private_key = self.path.join(format!("{name}-key.pem"));
        let csr = self.path.join(format!("{name}.csr.pem"));
        let extension_file = self.path.join(format!("{name}.ext"));
        fs::write(
            &extension_file,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=critical,{eku}\nsubjectAltName={san}\n"
            ),
        )
        .context("write test certificate extensions")?;
        run_openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            path_arg(&private_key)?,
            "-out",
            path_arg(&csr)?,
        ])?;
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            path_arg(&csr)?,
            "-CA",
            path_arg(&ca.certificate)?,
            "-CAkey",
            path_arg(&ca.private_key)?,
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            path_arg(&extension_file)?,
            "-out",
            path_arg(&certificate)?,
        ])?;
        Ok((certificate, private_key))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("test fixture path must be UTF-8")
}

pub(crate) fn run_openssl(args: &[&str]) -> Result<()> {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("OpenSSL is required for the isolated TLS acceptance")?;
    ensure!(status.success(), "OpenSSL test fixture generation failed");
    Ok(())
}
