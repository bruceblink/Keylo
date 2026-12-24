use anyhow::{ensure, Result};
use keylo::private_ca_signer_client::PrivateCaSignerClient;
use std::{
    fs,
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

pub(crate) struct SignerProcess {
    directory: PathBuf,
    pub(crate) socket_path: PathBuf,
    child: Child,
}

pub(crate) async fn start_signer_process(
    expected_config: &str,
    mode: &str,
    client_uid: u32,
) -> Result<SignerProcess> {
    start_signer_process_with_state(expected_config, mode, client_uid, None).await
}

pub(crate) async fn start_signer_process_with_state(
    expected_config: &str,
    mode: &str,
    client_uid: u32,
    result_store: Option<(i64, &Path)>,
) -> Result<SignerProcess> {
    let directory = short_socket_path();
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let socket_path = directory.join("s.sock");
    let mut command = Command::new(env!("CARGO_BIN_EXE_private_ca_signer_process"));
    command
        .arg(&socket_path)
        .arg(mode)
        .arg(expected_config)
        .arg(client_uid.to_string());
    if let Some((attempt, path)) = result_store {
        command.arg(attempt.to_string()).arg(path);
    }
    let child = command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut process = SignerProcess {
        directory,
        socket_path,
        child,
    };
    wait_for_socket(&mut process.child, &process.socket_path).await?;
    Ok(process)
}

impl SignerProcess {
    pub(crate) async fn stop(&mut self, kill: bool, expect_success: bool) -> Result<()> {
        if kill {
            let _ = self.child.start_kill();
        }
        let status = timeout(Duration::from_secs(3), self.child.wait()).await??;
        if self.socket_path.exists() {
            fs::remove_file(&self.socket_path)?;
        }
        fs::remove_dir(&self.directory)?;
        if expect_success && !kill {
            ensure!(status.success(), "signer process failed with {status}");
        } else if !expect_success {
            ensure!(
                !status.success(),
                "crash test signer unexpectedly succeeded"
            );
        }
        Ok(())
    }
}

impl Drop for SignerProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir(&self.directory);
    }
}

pub(crate) fn missing_socket_client() -> PrivateCaSignerClient {
    PrivateCaSignerClient::new_with_peer_uid(
        short_socket_path(),
        Duration::from_millis(100),
        current_uid(),
    )
}

pub(crate) fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn short_socket_path() -> PathBuf {
    PathBuf::from("/tmp").join(format!(
        "klo-acme-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ))
}

async fn wait_for_socket(process: &mut Child, path: &std::path::Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            anyhow::bail!("signer process exited before binding socket: {status}");
        }
        if Instant::now() >= deadline {
            anyhow::bail!("signer process socket did not appear before deadline");
        }
        sleep(Duration::from_millis(10)).await;
    }
}
