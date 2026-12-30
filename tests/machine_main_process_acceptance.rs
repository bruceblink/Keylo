//! Real main-binary acceptance for the isolated machine listener.
//!
//! The test is ignored during the default workspace run. It requires an
//! explicit disposable PostgreSQL 17 database and OpenSSL. It starts the
//! compiled Keylo binary with both listeners enabled, then verifies the
//! public/machine boundary and live application-constraint revocation.

use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{
        CreateApplicationRequest, CreateMachineCertificateApplicationConstraintParams,
        CreateMachineCertificateBindingParams,
    },
    routes::machine_workload::{MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE},
};
use reqwest::StatusCode;
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::sleep,
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

#[path = "support/machine_revocation_outbox_cases.rs"]
mod revocation_outbox_cases;
#[cfg(unix)]
#[path = "support/machine_revocation_restore.rs"]
mod revocation_restore;
#[path = "support/machine_trust_bundle_process_cases.rs"]
mod trust_bundle_cases;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-machine-main-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create certificate fixture directory");
        Self { path }
    }

    fn jwt_keys(&self) -> (PathBuf, PathBuf) {
        let private = self.path.join("jwt-private.pem");
        let public = self.path.join("jwt-public.pem");
        run_openssl([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            path(&private),
        ]);
        run_openssl([
            "pkey",
            "-in",
            path(&private),
            "-pubout",
            "-out",
            path(&public),
        ]);
        (private, public)
    }

    fn leaf(
        &self,
        name: &str,
        ca_certificate: &Path,
        ca_key: &Path,
        eku: &str,
        san: &str,
    ) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.crt.pem"));
        let private_key = self.path.join(format!("{name}.key.pem"));
        let csr = self.path.join(format!("{name}.csr.pem"));
        let extension_file = self.path.join(format!("{name}.ext"));
        fs::write(
            &extension_file,
            format!(
                "basicConstraints=critical,CA:FALSE\n\
                 keyUsage=critical,digitalSignature,keyEncipherment\n\
                 extendedKeyUsage=critical,{eku}\n\
                 subjectAltName={san}\n"
            ),
        )
        .expect("write certificate extensions");
        run_openssl([
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            path(&private_key),
            "-out",
            path(&csr),
        ]);
        run_openssl([
            "x509",
            "-req",
            "-in",
            path(&csr),
            "-CA",
            path(ca_certificate),
            "-CAkey",
            path(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            path(&extension_file),
            "-out",
            path(&certificate),
        ]);
        (certificate, private_key)
    }

    fn ca(&self) -> (PathBuf, PathBuf) {
        let certificate = self.path.join("ca.crt.pem");
        let private_key = self.path.join("ca.key.pem");
        run_openssl([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            "/CN=Keylo main machine CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path(&private_key),
            "-out",
            path(&certificate),
        ]);
        (certificate, private_key)
    }
}

impl Drop for CertificateFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn path(value: &Path) -> &str {
    value.to_str().expect("fixture path must be UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for this acceptance test");
    assert!(status.success(), "OpenSSL command failed");
}

fn pem_certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("read certificate PEM"))
        .collect::<Result<Vec<_>, _>>()
        .expect("decode certificate PEM")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn pem_private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("read private key PEM"))
        .expect("decode private key PEM")
}

fn client_config(ca: &Path, certificate: Option<&Path>, key: Option<&Path>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in pem_certificates(ca) {
        roots.add(certificate).expect("add machine CA root");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration")
            .with_root_certificates(roots);
    Arc::new(match (certificate, key) {
        (Some(certificate), Some(key)) => builder
            .with_client_auth_cert(pem_certificates(certificate), pem_private_key(key))
            .expect("client certificate configuration"),
        (None, None) => builder.with_no_client_auth(),
        _ => panic!("client certificate and key must be supplied together"),
    })
}

async fn machine_request(
    address: SocketAddr,
    ca: &Path,
    certificate: Option<&Path>,
    key: Option<&Path>,
    organization_id: &str,
    application_id: &str,
) -> Result<String, String> {
    let connector = TlsConnector::from(client_config(ca, certificate, key));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let server_name = ServerName::try_from(String::from("localhost"))
        .map_err(|error| format!("server name: {error}"))?;
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))?;
    let path =
        format!("/v1/machine/organizations/{organization_id}/applications/{application_id}/probe");
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Machine-Principal: forged\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|error| format!("write: {error}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(|error| format!("read: {error}"))?;
    String::from_utf8(response).map_err(|error| format!("response is not UTF-8: {error}"))
}

fn reserve_port() -> u16 {
    std::net::TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
        .expect("reserve loopback port")
        .local_addr()
        .expect("read reserved port")
        .port()
}

fn database_fixture_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must explicitly name PostgreSQL 17")
}

async fn seed_fixture(
    pool: &PgPool,
    client_certificate: &Path,
    workload: &str,
) -> (String, String, String) {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = db::create_organization(
        pool,
        &format!("main-machine-{suffix}"),
        "Main machine organization",
        "customer",
    )
    .await
    .expect("create organization");
    let user = db::create_user(
        pool,
        &format!("main-machine-owner-{suffix}"),
        &format!("main-machine-owner-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create owner");
    let owner = db::get_principal_by_ref(pool, "user", &user.id)
        .await
        .expect("read owner principal")
        .expect("owner principal exists");
    db::upsert_organization_membership(
        pool,
        &organization.id,
        &owner.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("create owner membership");
    let application = db::create_application_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        &CreateApplicationRequest {
            slug: format!("main-machine-{suffix}"),
            name: "Main machine application".to_owned(),
            description: None,
            kind: "api".to_owned(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await
    .expect("create application");
    let device = db::create_device_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        db::CreateDeviceParams {
            device_id: &format!("main-machine-device-{suffix}"),
            display_name: "Main machine device",
            organization_id: Some(&organization.id),
        },
    )
    .await
    .expect("create device");
    let certificate_der = pem_certificates(client_certificate)
        .into_iter()
        .next()
        .expect("client certificate exists");
    let fingerprint = hex::encode(Sha256::digest(certificate_der.as_ref()));
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: Some(&organization.id),
            trust_domain: "example.test",
            workload_path: workload,
            uri_san: &format!("spiffe://example.test{workload}"),
            certificate_sha256: &fingerprint,
            not_before: (Utc::now() - ChronoDuration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + ChronoDuration::hours(1)).naive_utc(),
        },
    )
    .await
    .expect("create certificate binding");
    let scopes = vec![MACHINE_PROBE_SCOPE.to_owned()];
    let audiences = vec![MACHINE_PROBE_AUDIENCE.to_owned()];
    let constraint = db::create_machine_certificate_application_constraint(
        pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &binding.id,
            application_id: &application.id,
            organization_id: &organization.id,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
        },
    )
    .await
    .expect("create application constraint");
    (organization.id, application.id, constraint.id)
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn wait_ready(port: u16) {
    let client = reqwest::Client::new();
    for _ in 0..60 {
        if client
            .get(format!("http://127.0.0.1:{port}/readyz"))
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::OK)
        {
            return;
        }
        sleep(Duration::from_millis(250)).await;
    }
    panic!("main Keylo process did not become ready on port {port}");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database, OpenSSL, and the built Keylo binary"]
async fn main_binary_serves_isolated_machine_listener_and_rechecks_revocation() {
    let database_url = database_fixture_url();
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (server_certificate, server_key) =
        fixture.leaf("server", &ca, &ca_key, "serverAuth", "DNS:localhost");
    let (client_certificate, client_key) = fixture.leaf(
        "client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/main",
    );
    let (organization_id, application_id, constraint_id) =
        seed_fixture(&pool, &client_certificate, "/workload/main").await;
    let server_port = reserve_port();
    let machine_port = reserve_port();
    let binary = env!("CARGO_BIN_EXE_keylo");
    let current_dir = std::env::current_dir().expect("read test current directory");
    let (jwt_private, jwt_public) = fixture.jwt_keys();
    let mut child = ChildGuard(Some(
        Command::new(binary)
            .current_dir(&current_dir)
            .env("DATABASE_URL", &database_url)
            .env("RUN_DATABASE_MIGRATIONS", "true")
            .env("ENVIRONMENT", "test")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", server_port.to_string())
            .env(
                "OIDC_PUBLIC_ISSUER",
                format!("http://127.0.0.1:{server_port}"),
            )
            .env("ALLOW_INSECURE_INTERNAL_HTTP", "true")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("MFA_SECRET_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .env("JWT_PRIVATE_KEY_PATH", jwt_private)
            .env("JWT_PUBLIC_KEY_PATH", jwt_public)
            .env("MTLS_ENABLED", "true")
            .env_remove("KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED")
            .env(
                "KEYLO_MACHINE_TRUST_BUNDLE_PATH",
                "/nonexistent/disabled-bundle",
            )
            .env("MTLS_CERT_PATH", &server_certificate)
            .env("MTLS_KEY_PATH", &server_key)
            .env("MTLS_CLIENT_CA_PATH", &ca)
            .env("MTLS_ADDR", "127.0.0.1")
            .env("MTLS_PORT", machine_port.to_string())
            .env("LOG_TO_FILE", "false")
            .env("RUST_LOG", "keylo=info,axum=warn")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn main Keylo binary"),
    ));
    wait_ready(server_port).await;

    let public_response = reqwest::get(format!(
        "http://127.0.0.1:{server_port}/v1/machine/organizations/{organization_id}/applications/{application_id}/probe"
    ))
    .await
    .expect("public request must complete");
    assert_eq!(public_response.status(), StatusCode::UNAUTHORIZED);
    let valid = machine_request(
        SocketAddr::from(([127, 0, 0, 1], machine_port)),
        &ca,
        Some(&client_certificate),
        Some(&client_key),
        &organization_id,
        &application_id,
    )
    .await
    .expect("valid machine request must complete");
    assert!(valid.starts_with("HTTP/1.1 200 OK"));
    assert!(valid.contains("\"principal_type\":\"device\""));
    assert!(!valid.contains("forged"));

    assert!(machine_request(
        SocketAddr::from(([127, 0, 0, 1], machine_port)),
        &ca,
        None,
        None,
        &organization_id,
        &application_id,
    )
    .await
    .is_err());
    let invalid = fixture.leaf(
        "invalid-client",
        &ca,
        &ca_key,
        "clientAuth",
        "DNS:workload.example.test",
    );
    assert!(machine_request(
        SocketAddr::from(([127, 0, 0, 1], machine_port)),
        &ca,
        Some(&invalid.0),
        Some(&invalid.1),
        &organization_id,
        &application_id,
    )
    .await
    .is_err());

    assert!(db::revoke_machine_certificate_application_constraint(
        &pool,
        &constraint_id,
        Some("main process acceptance revoke"),
    )
    .await
    .expect("revoke application constraint"));
    let revoked = machine_request(
        SocketAddr::from(([127, 0, 0, 1], machine_port)),
        &ca,
        Some(&client_certificate),
        Some(&client_key),
        &organization_id,
        &application_id,
    )
    .await
    .expect("revoked machine request must return HTTP response");
    assert!(revoked.starts_with("HTTP/1.1 403 Forbidden"));

    let child_process = child.0.as_mut().expect("child process exists");
    child_process.kill().expect("stop main Keylo process");
    child_process.wait().expect("reap main Keylo process");
    child.0 = None;
}
