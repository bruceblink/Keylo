use super::fixture_support::TestDirectory;
use anyhow::{Context, Result};
use std::{
    net::{IpAddr, SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{net::TcpStream, time::sleep};

const PROCESS_TIMEOUT: Duration = Duration::from_secs(90);

pub(crate) struct KeyloChild(pub(crate) Option<Child>);

pub(crate) struct ProcessPorts {
    pub(crate) public: u16,
    pub(crate) machine: u16,
}

impl KeyloChild {
    pub(crate) fn stop(&mut self) -> Result<()> {
        let Some(mut child) = self.0.take() else {
            return Ok(());
        };
        if child
            .try_wait()
            .context("check Keylo test process")?
            .is_none()
        {
            child.kill().context("stop Keylo test process")?;
        }
        child.wait().context("reap Keylo test process")?;
        Ok(())
    }
}

impl Drop for KeyloChild {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn reserve_port() -> Result<u16> {
    Ok(TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))?
        .local_addr()?
        .port())
}

pub(crate) fn reserve_ports() -> Result<ProcessPorts> {
    Ok(ProcessPorts {
        public: reserve_port()?,
        machine: reserve_port()?,
    })
}

pub(crate) fn start_keylo(
    database_url: &str,
    test_directory: &TestDirectory,
    server_certificate: &Path,
    server_key: &Path,
    ca_certificate: &Path,
    ports: &ProcessPorts,
) -> Result<KeyloChild> {
    let issuer = format!("https://localhost:{}", ports.public);
    let child = Command::new(env!("CARGO_BIN_EXE_keylo"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("DATABASE_URL", database_url)
        .env("RUN_DATABASE_MIGRATIONS", "true")
        .env("ENVIRONMENT", "test")
        .env("SERVER_ADDR", "127.0.0.1")
        .env("SERVER_PORT", ports.public.to_string())
        .env("OIDC_PUBLIC_ISSUER", &issuer)
        .env("OAUTH_STATE_BACKEND", "postgres")
        .env("SECURITY_STATE_BACKEND", "postgres")
        .env("ALLOW_IN_MEMORY_FALLBACK", "false")
        .env("ENABLE_SETUP_WIZARD", "false")
        .env("MAIL_PROVIDER", "disabled")
        .env("MFA_SECRET_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .env(
            "JWT_PRIVATE_KEY_PATH",
            test_directory.path.join("jwt-private.pem"),
        )
        .env(
            "JWT_PUBLIC_KEY_PATH",
            test_directory.path.join("jwt-public.pem"),
        )
        .env("TLS_ENABLED", "true")
        .env("TLS_CERT_PATH", server_certificate)
        .env("TLS_KEY_PATH", server_key)
        .env("MTLS_ENABLED", "true")
        .env("MTLS_CERT_PATH", server_certificate)
        .env("MTLS_KEY_PATH", server_key)
        .env("MTLS_CLIENT_CA_PATH", ca_certificate)
        .env("MTLS_ADDR", "127.0.0.1")
        .env("MTLS_PORT", ports.machine.to_string())
        .env("LOG_TO_FILE", "false")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start real Keylo binary with native TLS and machine mTLS")?;
    Ok(KeyloChild(Some(child)))
}

pub(crate) async fn wait_for_tcp_listener(child: &mut KeyloChild, port: u16) -> Result<()> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = tokio::time::Instant::now() + PROCESS_TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        if child
            .0
            .as_mut()
            .context("Keylo process guard is empty")?
            .try_wait()
            .context("check Keylo listener process")?
            .is_some()
        {
            anyhow::bail!("Keylo process exited before opening its listener");
        }
        if TcpStream::connect(address).await.is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(200)).await;
    }
    anyhow::bail!("Keylo listener did not bind on loopback")
}
