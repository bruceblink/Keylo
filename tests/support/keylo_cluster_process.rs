//! 双进程安装测试的临时目录和进程内签名密钥。

use anyhow::{Context, Result};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
};
use uuid::Uuid;

pub(crate) struct RuntimeConfig {
    pub(crate) binary: PathBuf,
    pub(crate) runtime_dir: PathBuf,
    pub(crate) run_id: String,
    pub(crate) private_pem: String,
    pub(crate) public_pem: String,
}

impl RuntimeConfig {
    pub(crate) fn new() -> Result<Self> {
        let run_id = Uuid::new_v4().simple().to_string();
        let runtime_dir = std::env::temp_dir().join(format!("keylo-cluster-{run_id}"));
        let (private_pem, public_pem) =
            keylo::config::generate_rsa_key_pair().map_err(anyhow::Error::msg)?;
        fs::create_dir(&runtime_dir).context("create private test directory")?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
            .context("restrict private test directory")?;
        Ok(Self {
            binary: PathBuf::from(env!("CARGO_BIN_EXE_keylo")),
            runtime_dir,
            run_id,
            private_pem,
            public_pem,
        })
    }
}

impl Drop for RuntimeConfig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

pub(crate) fn reserve_loopback_port() -> u16 {
    TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("reserve a loopback port")
        .local_addr()
        .expect("read reserved loopback port")
        .port()
}
