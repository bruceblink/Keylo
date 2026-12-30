use reqwest::{Client, StatusCode};
use rsa::{
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
    rand_core::OsRng,
    RsaPrivateKey, RsaPublicKey,
};
use serde_json::Value;
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

pub const ADMIN_PASSWORD: &str = "T7DualProcess#Acceptance123";

pub struct RuntimeConfig {
    pub binary: PathBuf,
    pub database_url: String,
    pub runtime_dir: PathBuf,
    pub run_id: String,
    pub username: String,
    pub runtime_only: bool,
    email: String,
    jwt_key_id: String,
}

impl Drop for RuntimeConfig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

pub struct KeyloProcess {
    child: Option<Child>,
    pub port: u16,
}

impl KeyloProcess {
    pub fn spawn_for_mode(config: &RuntimeConfig, port: u16, mode: &str) -> Self {
        Self::spawn_with_database_url(config, port, mode, Some(&config.database_url))
    }

    fn spawn_with_database_url(
        config: &RuntimeConfig,
        port: u16,
        mode: &str,
        database_url: Option<&str>,
    ) -> Self {
        let runtime_only = config.runtime_only;
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut command = Command::new(&config.binary);
        command
            .current_dir(&config.runtime_dir)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &config.runtime_dir)
            .env("ENVIRONMENT", "test")
            .env("KEYLO_MODE", mode)
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", port.to_string())
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", (!runtime_only).to_string())
            .env("MFA_REQUIRE_FOR_ADMINS", "false")
            .env("JWT_ISSUER", "t7-dual-process.test")
            .env("JWT_KEY_ID", &config.jwt_key_id)
            .env(
                "JWT_PRIVATE_KEY_PATH",
                config.runtime_dir.join("jwt-private.pem"),
            )
            .env(
                "JWT_PUBLIC_KEY_PATH",
                config.runtime_dir.join("jwt-public.pem"),
            )
            .env("LOG_TO_FILE", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("RUN_DATABASE_MIGRATIONS", (!runtime_only).to_string())
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(database_url) = database_url {
            command.env("DATABASE_URL", database_url);
        }
        if runtime_only {
            command.env("PGAPPNAME", format!("keylo-t7-{}", config.run_id));
        } else {
            command
                .env("SUPER_ADMIN_USERNAME", &config.username)
                .env("SUPER_ADMIN_EMAIL", &config.email)
                .env("SUPER_ADMIN_PASSWORD", ADMIN_PASSWORD)
                .env("ADMIN_CLIENT_ID", "t7-dual-process-machine")
                .env("ADMIN_CLIENT_SECRET", "T7DualProcessMachine#Acceptance123");
        }
        let child = command.spawn().expect("spawn the real Keylo binary");
        Self {
            child: Some(child),
            port,
        }
    }

    pub async fn wait_ready(&mut self, client: &Client) {
        let deadline = Instant::now() + Duration::from_secs(90);
        let url = endpoint(self.port, "/readyz");
        while Instant::now() < deadline {
            self.assert_running();
            if let Ok(response) = client.get(&url).send().await {
                if response.status() == StatusCode::OK {
                    let body: Value = response.json().await.expect("read readiness JSON");
                    assert_eq!(body["status"], "ok");
                    assert_eq!(body["checks"]["database"], "ok");
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("Keylo did not become ready on loopback port {}", self.port);
    }

    /// Check the original child handle without restarting the process.
    pub fn assert_running(&mut self) {
        let child = self.child.as_mut().expect("Keylo process handle is active");
        if let Some(status) = child.try_wait().expect("check Keylo process state") {
            panic!("the original Keylo process exited with {status}");
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let status = match child.try_wait().expect("check Keylo process before stop") {
                Some(status) => status,
                None => {
                    child.kill().expect("stop the Keylo test process");
                    child.wait().expect("reap the Keylo test process")
                }
            };
            assert!(
                !status.success(),
                "forced stop should terminate the test process"
            );
        }
    }
}

impl Drop for KeyloProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn endpoint(port: u16, path: &str) -> String {
    format!("http://127.0.0.1:{port}{path}")
}

pub fn reserve_loopback_port() -> u16 {
    TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("reserve a loopback port")
        .local_addr()
        .expect("read reserved loopback port")
        .port()
}

pub fn runtime_config_for_local_database(
    database_url: String,
    database_prefix: &str,
) -> RuntimeConfig {
    let url = Url::parse(&database_url).expect("test database URL must parse");
    assert!(matches!(url.scheme(), "postgres" | "postgresql"));
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(!url.username().is_empty());
    assert!(url
        .path()
        .trim_start_matches('/')
        .starts_with(&format!("{database_prefix}_")));
    assert!(url.query().is_none() && url.fragment().is_none());

    let run_id = Uuid::new_v4().simple().to_string();
    let runtime_dir = std::env::temp_dir().join(format!("keylo-t7-process-{run_id}"));
    fs::create_dir(&runtime_dir).expect("create private test runtime directory");
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
        .expect("restrict test runtime directory permissions");
    create_shared_jwt_keys(&runtime_dir);

    RuntimeConfig {
        binary: PathBuf::from(env!("CARGO_BIN_EXE_keylo")),
        database_url,
        runtime_dir,
        run_id: run_id.clone(),
        username: format!("t7-dual-admin-{run_id}"),
        runtime_only: false,
        email: format!("t7-dual-admin-{run_id}@example.test"),
        jwt_key_id: format!("t7-dual-{run_id}"),
    }
}

fn create_shared_jwt_keys(runtime_dir: &std::path::Path) {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).expect("generate synthetic JWT key");
    let public_key = RsaPublicKey::from(&private_key);
    let private_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode synthetic private key");
    let public_pem = public_key
        .to_public_key_pem(LineEnding::LF)
        .expect("encode synthetic public key");
    let private_path = runtime_dir.join("jwt-private.pem");
    let public_path = runtime_dir.join("jwt-public.pem");
    fs::write(&private_path, private_pem.as_bytes()).expect("write test JWT private key");
    fs::write(&public_path, public_pem.as_bytes()).expect("write test JWT public key");
    fs::set_permissions(private_path, fs::Permissions::from_mode(0o600))
        .expect("restrict test JWT private key permissions");
    fs::set_permissions(public_path, fs::Permissions::from_mode(0o600))
        .expect("restrict test JWT public key permissions");
}
