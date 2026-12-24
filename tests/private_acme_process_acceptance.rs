//! Real Keylo process acceptance for the private ACME startup boundary.
//!
//! The test uses only a fresh local PostgreSQL database and a synthetic TLS
//! root. It verifies default-off behavior, rejected startup combinations, and
//! the configured account-stage directory on the normal binary path.

#[cfg(unix)]
#[path = "support/private_acme_dns_grants.rs"]
mod private_acme_dns_grants;
#[cfg(unix)]
#[path = "support/private_acme_process_dns_grants.rs"]
mod process_dns_grants;
#[cfg(unix)]
#[path = "support/test_database.rs"]
mod test_database;

#[cfg(unix)]
use anyhow::{ensure, Context, Result};
#[cfg(unix)]
use keylo::db;
#[cfg(unix)]
use keylo::{
    models::EnqueueSchedulerTaskRequest, private_ca_crl_scheduler::PRIVATE_CA_CRL_REFRESH_TASK_TYPE,
};
#[cfg(unix)]
use reqwest::{Certificate, Client, StatusCode};
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
#[cfg(unix)]
use uuid::Uuid;

#[cfg(unix)]
const PROCESS_TIMEOUT: Duration = Duration::from_secs(90);
#[cfg(unix)]
const PROCESS_ADMIN_PASSWORD: &str = "Synthetic-Process-Test-123!";

#[cfg(unix)]
struct RuntimeDirectory {
    binary: PathBuf,
    database_url: String,
    path: PathBuf,
    run_id: String,
}

#[cfg(unix)]
impl RuntimeDirectory {
    fn new(database_url: &str) -> Result<Self> {
        let run_id = Uuid::new_v4().simple().to_string();
        let path = std::env::temp_dir().join(format!("keylo-private-acme-process-{run_id}"));
        fs::create_dir(&path)?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;

        let private_key = path.join("jwt-private.pem");
        let public_key = path.join("jwt-public.pem");
        run_openssl(&[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            path_arg(&private_key)?,
        ])?;
        run_openssl(&[
            "pkey",
            "-in",
            path_arg(&private_key)?,
            "-pubout",
            "-out",
            path_arg(&public_key)?,
        ])?;
        Ok(Self {
            binary: PathBuf::from(env!("CARGO_BIN_EXE_keylo")),
            database_url: database_url.to_owned(),
            path,
            run_id,
        })
    }
}

#[cfg(unix)]
impl Drop for RuntimeDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
struct RunningKeylo {
    child: Option<Child>,
    port: u16,
    scheme: &'static str,
    username: String,
}

#[cfg(unix)]
struct ProcessOptions<'a> {
    mode: &'a str,
    acme_enabled: bool,
    tls_material: Option<(&'a Path, &'a Path)>,
    trust_domain_id: &'a str,
    capture_stderr: bool,
}

#[cfg(unix)]
impl RunningKeylo {
    fn stop(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        if child.try_wait()?.is_none() {
            child.kill()?;
        }
        let status = child.wait()?;
        ensure!(
            !status.success(),
            "forced Keylo test-process stop should fail"
        );
        Ok(())
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}://127.0.0.1:{}{path}", self.scheme, self.port)
    }

    async fn wait_ready(&mut self, client: &Client) -> Result<()> {
        let deadline = Instant::now() + PROCESS_TIMEOUT;
        let ready_url = self.endpoint("/readyz");
        while Instant::now() < deadline {
            if let Some(status) = self
                .child
                .as_mut()
                .context("Keylo test process was already stopped")?
                .try_wait()?
            {
                anyhow::bail!("Keylo exited before readiness with {status}");
            }
            if let Ok(response) = client.get(&ready_url).send().await {
                if response.status() == StatusCode::OK {
                    let body = response.json::<Value>().await?;
                    ensure!(body["status"] == "ok");
                    ensure!(body["checks"]["database"] == "ok");
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        anyhow::bail!("Keylo did not become ready on 127.0.0.1:{}", self.port)
    }
}

#[cfg(unix)]
impl Drop for RunningKeylo {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; run scripts/private_acme_http_acceptance.sh"]
async fn normal_keylo_process_gates_private_acme_on_mode_and_tls() -> Result<()> {
    let prefix = "keylo_private_acme_process";
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database(prefix).await?;
    let result = tokio::time::timeout(
        PROCESS_TIMEOUT * 3,
        run_process_acceptance(&database_url, &pool),
    )
    .await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result.context("normal Keylo ACME process acceptance exceeded its deadline")??;
    cleanup?;
    Ok(())
}

#[cfg(unix)]
async fn run_process_acceptance(database_url: &str, pool: &sqlx::PgPool) -> Result<()> {
    db::run_migrations(pool).await?;
    let queued_crl_task = db::enqueue_scheduler_task(
        pool,
        &EnqueueSchedulerTaskRequest {
            task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
            input: serde_json::json!({}),
            idempotency_key: Some("normal-http-process-crl-worker-stays-off".to_owned()),
        },
        "process-acceptance",
    )
    .await?;
    let setup =
        private_acme_dns_grants::create_domain_setup(pool, &Uuid::new_v4().simple().to_string())
            .await?;
    let runtime = RuntimeDirectory::new(database_url)?;

    verify_mode_and_tls_rejections(&runtime, &setup.trust_domain_id)?;
    verify_default_off_process(
        &runtime,
        &setup.trust_domain_id,
        pool,
        &queued_crl_task.task.id,
    )
    .await?;
    verify_enabled_tls_process(&runtime, &setup).await
}

#[cfg(unix)]
fn verify_mode_and_tls_rejections(runtime: &RuntimeDirectory, trust_domain_id: &str) -> Result<()> {
    let port = reserve_port()?;
    let (status, stderr) = run_until_exit(
        runtime,
        port,
        ProcessOptions {
            mode: "standalone-admin",
            acme_enabled: true,
            tls_material: None,
            trust_domain_id,
            capture_stderr: true,
        },
    )?;
    ensure!(!status.success());
    ensure!(stderr.contains("requires KEYLO_MODE=standalone-pki"));
    eprintln!("Private ACME wrong-mode startup rejection: passed.");

    let port = reserve_port()?;
    let (status, stderr) = run_until_exit(
        runtime,
        port,
        ProcessOptions {
            mode: "standalone-pki",
            acme_enabled: true,
            tls_material: None,
            trust_domain_id,
            capture_stderr: true,
        },
    )?;
    ensure!(!status.success());
    ensure!(stderr.contains("requires TLS_ENABLED=true"));
    eprintln!("Private ACME TLS-required startup rejection: passed.");
    Ok(())
}

#[cfg(unix)]
async fn verify_default_off_process(
    runtime: &RuntimeDirectory,
    trust_domain_id: &str,
    pool: &sqlx::PgPool,
    queued_crl_task_id: &str,
) -> Result<()> {
    let port = reserve_port()?;
    let mut process = spawn_keylo(
        runtime,
        port,
        ProcessOptions {
            mode: "standalone-pki",
            acme_enabled: false,
            tls_material: None,
            trust_domain_id: "",
            capture_stderr: false,
        },
    )?;
    eprintln!("Normal Keylo default-off process port: {port}.");
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()?;
    process.wait_ready(&client).await?;
    let response = client
        .get(process.endpoint("/acme/directory"))
        .send()
        .await?;
    ensure!(response.status() == StatusCode::UNAUTHORIZED);
    let body = response.text().await?;
    ensure!(!body.contains("account-nonce-only"));
    process_dns_grants::assert_grant_route_absent(
        &client,
        &format!("http://127.0.0.1:{}", process.port),
        &process.username,
        trust_domain_id,
    )
    .await?;
    eprintln!("Normal Keylo default-off directory check: route denied before ACME response.");
    process.stop()?;
    let (status, attempts): (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM scheduler_tasks WHERE id = $1")
            .bind(queued_crl_task_id)
            .fetch_one(pool)
            .await?;
    ensure!(status == "queued" && attempts == 0);
    eprintln!("Normal Keylo HTTP process did not start the CRL worker.");
    Ok(())
}

#[cfg(unix)]
async fn verify_enabled_tls_process(
    runtime: &RuntimeDirectory,
    setup: &private_acme_dns_grants::DomainSetup,
) -> Result<()> {
    let (certificate, private_key, root_certificate) = generate_tls_material(&runtime.path)?;
    let port = reserve_port()?;
    let directory_url = format!("https://127.0.0.1:{port}/acme/directory");
    eprintln!("Normal Keylo standalone-pki HTTPS process port: {port}.");
    let mut process = spawn_keylo(
        runtime,
        port,
        ProcessOptions {
            mode: "standalone-pki",
            acme_enabled: true,
            tls_material: Some((&certificate, &private_key)),
            trust_domain_id: &setup.trust_domain_id,
            capture_stderr: false,
        },
    )?;
    let client = trusted_client(&root_certificate)?;
    process.wait_ready(&client).await?;

    let directory_response = client.get(&directory_url).send().await?;
    ensure!(directory_response.status() == StatusCode::OK);
    let directory = directory_response.json::<Value>().await?;
    ensure!(directory.get("newOrder").is_none());
    ensure!(directory["meta"]["keyloPhase"] == "account-nonce-only");
    ensure!(directory["newNonce"] == format!("https://127.0.0.1:{port}/acme/new-nonce"));

    let nonce_url = directory["newNonce"]
        .as_str()
        .context("private ACME directory must advertise newNonce")?;
    let get_nonce = client.get(nonce_url).send().await?;
    ensure!(get_nonce.status() == StatusCode::NO_CONTENT);
    ensure!(!get_nonce.headers().get("replay-nonce").is_none());
    let head_nonce = client.head(nonce_url).send().await?;
    ensure!(head_nonce.status() == StatusCode::OK);
    ensure!(head_nonce.headers().get("replay-nonce").is_some());
    ensure!(head_nonce
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .is_some_and(|value| value == "no-store"));
    process_dns_grants::create_and_read_grant(
        &client,
        &format!("https://127.0.0.1:{port}"),
        &process.username,
        setup,
        &runtime.run_id,
    )
    .await?;
    eprintln!("Normal Keylo TLS DNS grant create/read: passed.");
    process.stop()?;
    Ok(())
}

#[cfg(unix)]
fn spawn_keylo(
    runtime: &RuntimeDirectory,
    port: u16,
    options: ProcessOptions<'_>,
) -> Result<RunningKeylo> {
    let run_id = Uuid::new_v4().simple().to_string();
    let username = format!("acme-process-{run_id}");
    let tls_enabled = options.tls_material.is_some();
    let mut command = Command::new(&runtime.binary);
    command
        .current_dir(&runtime.path)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &runtime.path)
        .env("ENVIRONMENT", "test")
        .env("KEYLO_MODE", options.mode)
        .env("SERVER_ADDR", "127.0.0.1")
        .env("SERVER_PORT", port.to_string())
        .env("DATABASE_URL", &runtime.database_url)
        .env("ALLOW_IN_MEMORY_FALLBACK", "false")
        .env("ENABLE_SETUP_WIZARD", "false")
        .env("ENABLE_SUPER_ADMIN_BOOTSTRAP", "true")
        .env("SUPER_ADMIN_USERNAME", &username)
        .env(
            "SUPER_ADMIN_EMAIL",
            format!("acme-process-{run_id}@example.test"),
        )
        .env("SUPER_ADMIN_PASSWORD", PROCESS_ADMIN_PASSWORD)
        .env("ADMIN_CLIENT_ID", format!("acme-process-client-{run_id}"))
        .env(
            "ADMIN_CLIENT_SECRET",
            format!("Synthetic-Client-{run_id}-Secret"),
        )
        .env("MFA_REQUIRE_FOR_ADMINS", "false")
        .env("OAUTH_STATE_BACKEND", "postgres")
        .env("SECURITY_STATE_BACKEND", "postgres")
        .env("JWT_ISSUER", "private-acme-process.test")
        .env("JWT_KEY_ID", &runtime.run_id)
        .env("JWT_PRIVATE_KEY_PATH", runtime.path.join("jwt-private.pem"))
        .env("JWT_PUBLIC_KEY_PATH", runtime.path.join("jwt-public.pem"))
        .env("LOG_TO_FILE", "false")
        .env("MAIL_PROVIDER", "disabled")
        // The worker process has a separate subcommand. Normal HTTP startup
        // must leave queued CRL work untouched even when this variable exists.
        .env("KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED", "true")
        .env("RUN_DATABASE_MIGRATIONS", "true")
        .env("RUST_LOG", "error")
        .env("TLS_ENABLED", tls_enabled.to_string());
    if let Some((certificate, private_key)) = options.tls_material {
        command
            .env("TLS_CERT_PATH", certificate)
            .env("TLS_KEY_PATH", private_key);
    }
    if options.acme_enabled {
        command
            .env("KEYLO_PRIVATE_ACME_ENABLED", "true")
            .env(
                "KEYLO_PRIVATE_ACME_DIRECTORY_URL",
                format!("https://127.0.0.1:{port}/acme/directory"),
            )
            .env(
                "KEYLO_PRIVATE_ACME_TRUST_DOMAIN_ID",
                options.trust_domain_id,
            );
    }
    let stderr = if options.capture_stderr {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()?;
    Ok(RunningKeylo {
        child: Some(child),
        port,
        scheme: if tls_enabled { "https" } else { "http" },
        username,
    })
}

#[cfg(unix)]
fn run_until_exit(
    runtime: &RuntimeDirectory,
    port: u16,
    mut options: ProcessOptions<'_>,
) -> Result<(std::process::ExitStatus, String)> {
    options.capture_stderr = true;
    let mut process = spawn_keylo(runtime, port, options)?;
    let mut child = process
        .child
        .take()
        .context("failed-start process handle is missing")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            return Ok((
                output.status,
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("invalid private ACME process configuration did not exit");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn generate_tls_material(directory: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let certificate = directory.join("private-acme-server.crt.pem");
    let private_key = directory.join("private-acme-server.key.pem");
    let root_certificate = directory.join("private-acme-test-root.crt.pem");
    let root_private_key = directory.join("private-acme-test-root.key.pem");
    let request = directory.join("private-acme-server.csr.pem");
    let extensions = directory.join("private-acme-server.ext");
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-sha256",
        "-days",
        "1",
        "-subj",
        "/CN=Keylo private ACME process test root",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        path_arg(&root_private_key)?,
        "-out",
        path_arg(&root_certificate)?,
    ])?;
    run_openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        "/CN=127.0.0.1",
        "-keyout",
        path_arg(&private_key)?,
        "-out",
        path_arg(&request)?,
    ])?;
    fs::write(
        &extensions,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )?;
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        path_arg(&request)?,
        "-CA",
        path_arg(&root_certificate)?,
        "-CAkey",
        path_arg(&root_private_key)?,
        "-CAcreateserial",
        "-days",
        "1",
        "-sha256",
        "-extfile",
        path_arg(&extensions)?,
        "-out",
        path_arg(&certificate)?,
    ])?;
    Ok((certificate, private_key, root_certificate))
}

#[cfg(unix)]
fn run_openssl(arguments: &[&str]) -> Result<()> {
    let status = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("OpenSSL is required for the synthetic process TLS test")?;
    ensure!(
        status.success(),
        "OpenSSL failed to generate local TLS material"
    );
    Ok(())
}

#[cfg(unix)]
fn trusted_client(root_certificate: &Path) -> Result<Client> {
    let root = Certificate::from_pem(&fs::read(root_certificate)?)?;
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .add_root_certificate(root)
        .build()?)
}

#[cfg(unix)]
fn reserve_port() -> Result<u16> {
    Ok(TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?
        .local_addr()?
        .port())
}

#[cfg(unix)]
fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("temporary process path is not UTF-8")
}
