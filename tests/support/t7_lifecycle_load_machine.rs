//! Local Keylo process and authenticated TLS probes for the bounded load test.

use std::{
    fs,
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreateApplicationRequest, CreateMachineCertificateApplicationConstraintParams,
        CreateMachineCertificateBindingParams,
    },
    routes::machine_workload::{MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE},
};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use super::ca::CaFixture;

/// The child is stopped even when a probe or setup step fails.
pub struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Service {
    pub fn pid(&self) -> u32 {
        self.0.id()
    }

    pub fn start(database: &str, redis: &str, ca: &CaFixture, port: u16) -> Result<Self> {
        let child = Command::new(env!("CARGO_BIN_EXE_keylo"))
            .env("DATABASE_URL", database)
            .env("REDIS_URL", redis)
            .env("RUN_DATABASE_MIGRATIONS", "true")
            .env("ENVIRONMENT", "test")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", port.to_string())
            .env("OIDC_PUBLIC_ISSUER", format!("http://127.0.0.1:{port}"))
            .env("ALLOW_INSECURE_INTERNAL_HTTP", "true")
            .env("OAUTH_STATE_BACKEND", "postgres")
            .env("SECURITY_STATE_BACKEND", "postgres")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("MFA_SECRET_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .env("JWT_PRIVATE_KEY_PATH", ca.0.join("jwt-private.pem"))
            .env("JWT_PUBLIC_KEY_PATH", ca.0.join("jwt-public.pem"))
            .env("MTLS_ENABLED", "true")
            .env("MTLS_CERT_PATH", ca.0.join("machine-server.pem"))
            .env("MTLS_KEY_PATH", ca.0.join("machine-server.key"))
            .env("MTLS_CLIENT_CA_PATH", ca.0.join("root.pem"))
            .env("MTLS_ADDR", "127.0.0.1")
            .env("MTLS_PORT", (port + 1).to_string())
            .env_remove("KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED")
            .env("LOG_TO_FILE", "false")
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self(child))
    }
}

/// A new TLS connection is used for every request, including certificate verification.
#[derive(Clone)]
pub struct Probe {
    connector: TlsConnector,
    address: SocketAddr,
    path: String,
}

impl Probe {
    pub async fn request(&self) -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let tcp = TcpStream::connect(self.address).await?;
            let mut tls = self
                .connector
                .connect(ServerName::try_from("localhost")?, tcp)
                .await?;
            tls.write_all(
                format!(
                    "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    self.path
                )
                .as_bytes(),
            )
            .await?;
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await?;
            ensure!(
                response.starts_with(b"HTTP/1.1 200"),
                "machine probe rejected"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("machine probe timed out")??;
        Ok(())
    }

    pub async fn idle_connection(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(self.address).await?;
        Ok(self
            .connector
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?)
    }
}

/// Generate test-only server and client credentials and register the client through Keylo.
pub async fn seed(pool: &PgPool, ca: &CaFixture, port: u16) -> Result<(Probe, String)> {
    ca.openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        "jwt-private.pem",
    ])?;
    ca.openssl(&[
        "pkey",
        "-in",
        "jwt-private.pem",
        "-pubout",
        "-out",
        "jwt-public.pem",
    ])?;
    make_leaf(
        ca,
        "machine-server",
        "localhost",
        "serverAuth",
        "DNS:localhost",
        "201",
    )?;
    make_leaf(
        ca,
        "machine-client",
        "load-client",
        "clientAuth",
        "URI:spiffe://example.test/workload/load",
        "202",
    )?;
    let suffix = Uuid::new_v4().simple().to_string();
    let org =
        db::create_organization(pool, &format!("load-{suffix}"), "Load test", "customer").await?;
    let user = db::create_user(
        pool,
        &format!("load-{suffix}"),
        &format!("load-{suffix}@example.test"),
        None,
    )
    .await?;
    let owner = db::get_principal_by_ref(pool, "user", &user.id)
        .await?
        .context("owner missing")?;
    db::upsert_organization_membership(pool, &org.id, &owner.id, "active", None, Some("owner"))
        .await?;
    let app = db::create_application_as_organization_manager(
        pool,
        &org.id,
        &owner.id,
        &CreateApplicationRequest {
            slug: format!("load-{suffix}"),
            name: "Load test".into(),
            description: None,
            kind: "api".into(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await?;
    let device = db::create_device_as_organization_manager(
        pool,
        &org.id,
        &owner.id,
        db::CreateDeviceParams {
            device_id: &format!("load-{suffix}"),
            display_name: "Load test",
            organization_id: Some(&org.id),
        },
    )
    .await?;
    let cert = CertificateDer::from_pem_slice(&fs::read(ca.0.join("machine-client.pem"))?)?;
    let fingerprint = hex::encode(Sha256::digest(cert.as_ref()));
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: Some(&org.id),
            trust_domain: "example.test",
            workload_path: "/workload/load",
            uri_san: "spiffe://example.test/workload/load",
            certificate_sha256: &fingerprint,
            not_before: (Utc::now() - ChronoDuration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + ChronoDuration::hours(1)).naive_utc(),
        },
    )
    .await?;
    db::create_machine_certificate_application_constraint(
        pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &binding.id,
            application_id: &app.id,
            organization_id: &org.id,
            allowed_scopes: &[MACHINE_PROBE_SCOPE.into()],
            allowed_audiences: &[MACHINE_PROBE_AUDIENCE.into()],
        },
    )
    .await?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        ca.0.join("root.pem"),
    )?)?)?;
    let key = PrivateKeyDer::from_pem_slice(&fs::read(ca.0.join("machine-client.key"))?)?;
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key)?;
    // Measure complete TLS handshakes for each connection.
    config.resumption = rustls::client::Resumption::disabled();
    Ok((
        Probe {
            connector: TlsConnector::from(Arc::new(config)),
            address: ([127, 0, 0, 1], port + 1).into(),
            path: format!(
                "/v1/machine/organizations/{}/applications/{}/probe",
                org.id, app.id
            ),
        },
        binding.id,
    ))
}

fn make_leaf(
    ca: &CaFixture,
    name: &str,
    cn: &str,
    eku: &str,
    san: &str,
    serial: &str,
) -> Result<()> {
    let key = format!("{name}.key");
    let csr = format!("{name}.csr");
    let pem = format!("{name}.pem");
    ca.openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        &format!("/CN={cn}"),
        "-addext",
        &format!("extendedKeyUsage={eku}"),
        "-addext",
        &format!("subjectAltName={san}"),
        "-keyout",
        &key,
        "-out",
        &csr,
    ])?;
    ca.openssl(&[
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
        "1",
        "-copy_extensions",
        "copy",
        "-out",
        &pem,
    ])
}

pub fn wait_ready(port: u16) -> Result<()> {
    for _ in 0..120 {
        if std::net::TcpStream::connect(("127.0.0.1", port + 1)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    anyhow::bail!("Keylo machine listener did not start")
}

pub fn ports() -> Result<u16> {
    // Reserve adjacent loopback ports only for this process startup.
    for _ in 0..100 {
        let first = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let port = first.local_addr()?.port();
        if port < u16::MAX && std::net::TcpListener::bind(("127.0.0.1", port + 1)).is_ok() {
            return Ok(port);
        }
    }
    anyhow::bail!("no adjacent loopback ports available")
}
