use anyhow::{ensure, Result};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;

pub(super) struct CaFixture(pub(super) PathBuf);

impl CaFixture {
    pub(super) fn new() -> Result<Self> {
        let path = Path::new("/tmp").join(format!("keylo-crl-{}", Uuid::new_v4().simple()));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let fixture = Self(path);
        fixture.openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "60",
            "-subj",
            "/CN=Keylo Test Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "root.key",
            "-out",
            "root.pem",
        ])?;
        fixture.openssl(&[
            "x509", "-in", "root.pem", "-outform", "DER", "-out", "root.der",
        ])?;
        fs::write(
            fixture.0.join("ca-ext.cnf"),
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )?;
        for (name, serial) in [("a", "1"), ("b", "2")] {
            let key = format!("{name}.key");
            let csr = format!("{name}.csr");
            let pem = format!("{name}.pem");
            let der = format!("{name}.der");
            fixture.openssl(&[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                &format!("/CN=Keylo Test Issuer {name}"),
                "-keyout",
                &key,
                "-out",
                &csr,
            ])?;
            fixture.openssl(&[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                "root.pem",
                "-CAkey",
                "root.key",
                "-set_serial",
                serial,
                "-days",
                "30",
                "-extfile",
                "ca-ext.cnf",
                "-out",
                &pem,
            ])?;
            fixture.openssl(&["x509", "-in", &pem, "-outform", "DER", "-out", &der])?;
            fs::create_dir(fixture.0.join(format!("{name}-new")))?;
            fs::write(fixture.0.join(format!("{name}-index")), "")?;
            fs::write(fixture.0.join(format!("{name}-serial")), "1000\n")?;
            fs::write(fixture.0.join(format!("{name}-crlnumber")), "1000\n")?;
            fs::write(fixture.0.join(format!("{name}.cnf")), format!("[ca]\ndefault_ca=CA\n[CA]\ndatabase={name}-index\nnew_certs_dir={name}-new\ncertificate={pem}\nprivate_key={key}\nserial={name}-serial\ncrlnumber={name}-crlnumber\ndefault_md=sha256\ndefault_days=7\ndefault_crl_days=7\npolicy=policy\ncopy_extensions=copy\n[policy]\ncommonName=supplied\n"))?;
        }
        fixture.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=server.keylo.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            "subjectAltName=DNS:server.keylo.test",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
        ])?;
        fixture.openssl(&[
            "ca", "-config", "a.cnf", "-batch", "-in", "leaf.csr", "-out", "leaf.pem",
        ])?;
        fixture.openssl(&[
            "x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der",
        ])?;
        fixture.openssl(&[
            "req",
            "-in",
            "leaf.csr",
            "-outform",
            "DER",
            "-out",
            "leaf.csr.der",
        ])?;
        Ok(fixture)
    }

    pub(super) fn openssl(&self, args: &[&str]) -> Result<()> {
        let status = Command::new("openssl")
            .current_dir(&self.0)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        ensure!(status.success(), "OpenSSL operation failed");
        Ok(())
    }

    pub(super) fn bytes(&self, name: &str) -> Result<Vec<u8>> {
        Ok(fs::read(self.0.join(name))?)
    }

    pub(super) fn crl(&self, issuer: &str) -> Result<Vec<u8>> {
        self.openssl(&[
            "ca",
            "-config",
            &format!("{issuer}.cnf"),
            "-batch",
            "-gencrl",
            "-out",
            "crl.pem",
        ])?;
        self.openssl(&[
            "crl", "-in", "crl.pem", "-outform", "DER", "-out", "crl.der",
        ])?;
        self.bytes("crl.der")
    }
}

impl Drop for CaFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
