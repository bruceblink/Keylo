//! Real machine mTLS negative matrix against PostgreSQL 17.
//!
//! The ignored test uses one disposable PostgreSQL database and one machine
//! listener. Assertions go through TLS, Axum and the database resolver.

use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    config::Config,
    db,
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr},
    models::{
        CreateApplicationRequest, CreateMachineCertificateApplicationConstraintParams,
        CreateMachineCertificateBindingParams,
    },
    routes::machine_workload::{MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE},
    startup,
};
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
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-machine-negative-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("fixture directory must be created");
        Self { path }
    }

    fn ca(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.ca.crt.pem"));
        let private_key = self.path.join(format!("{name}.ca.key.pem"));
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
            &format!("/CN={name} machine CA"),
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

    fn leaf(
        &self,
        name: &str,
        ca_certificate: &Path,
        ca_key: &Path,
        extended_key_usage: &str,
        subject_alt_name: &str,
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
                 extendedKeyUsage=critical,{extended_key_usage}\n\
                 subjectAltName={subject_alt_name}\n"
            ),
        )
        .expect("leaf extension file must be written");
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
        .expect("OpenSSL is required for this acceptance");
    assert!(status.success(), "OpenSSL command failed");
}

fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("certificate PEM must be readable"))
        .collect::<Result<Vec<_>, _>>()
        .expect("certificate PEM must decode")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("private key PEM must be readable"))
        .expect("private key PEM must decode")
}

fn client_config(
    server_ca: &Path,
    client_certificate: Option<&Path>,
    client_key: Option<&Path>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(server_ca) {
        roots.add(certificate).expect("server CA must be a root");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration must build")
            .with_root_certificates(roots);
    let config = match (client_certificate, client_key) {
        (Some(certificate), Some(key)) => builder
            .with_client_auth_cert(certificates(certificate), private_key(key))
            .expect("client certificate configuration must build"),
        (None, None) => builder.with_no_client_auth(),
        _ => panic!("client certificate and key must be supplied together"),
    };
    Arc::new(config)
}

fn server_config(
    server_certificate: &Path,
    server_key: &Path,
    machine_ca: &Path,
) -> Arc<rustls::ServerConfig> {
    keylo::mtls::MtlsConfig::from_settings(keylo::mtls::MtlsSettings::enabled(
        server_certificate,
        server_key,
        machine_ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    ))
    .expect("machine TLS configuration must build")
    .server_config()
    .expect("machine TLS configuration must be enabled")
}

async fn start_machine_server(
    database_url: &str,
    server_certificate: &Path,
    server_key: &Path,
    machine_ca: &Path,
) -> (SocketAddr, JoinHandle<()>) {
    let routers = startup::init_runtime_routers_with_db(test_config(database_url), database_url)
        .await
        .expect("runtime routers must initialize");
    let listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address must parse"),
        server_config(server_certificate, server_key, machine_ca),
    )
    .await
    .expect("machine listener must bind");
    let address = listener.local_addr().expect("machine listener address");
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            routers
                .machine
                .into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
        )
        .await;
    });
    (address, task)
}

async fn open_machine_stream(
    address: SocketAddr,
    server_ca: &Path,
    client_certificate: Option<&Path>,
    client_key: Option<&Path>,
) -> Result<TlsStream<TcpStream>, String> {
    let connector = TlsConnector::from(client_config(server_ca, client_certificate, client_key));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let server_name = ServerName::try_from(String::from("localhost"))
        .map_err(|error| format!("server name: {error}"))?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))
}

async fn machine_request(
    address: SocketAddr,
    server_ca: &Path,
    client_certificate: Option<&Path>,
    client_key: Option<&Path>,
    path: &str,
) -> Result<String, String> {
    let mut stream =
        open_machine_stream(address, server_ca, client_certificate, client_key).await?;
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Machine-Principal: forged\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|error| format!("write: {error}"))?;
    read_http_response(&mut stream).await
}

async fn keep_alive_request(
    stream: &mut TlsStream<TcpStream>,
    path: &str,
) -> Result<String, String> {
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Machine-Principal: forged\r\nConnection: keep-alive\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|error| format!("write: {error}"))?;
    read_http_response(stream).await
}

async fn read_http_response(stream: &mut TlsStream<TcpStream>) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut response_end = None;
    loop {
        let mut chunk = [0_u8; 2048];
        let read = timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .map_err(|error| format!("read timeout: {error}"))?
            .map_err(|error| format!("read: {error}"))?;
        if read == 0 {
            return Err("connection closed before response".to_owned());
        }
        bytes.extend_from_slice(&chunk[..read]);
        if response_end.is_none() {
            if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let header_end = index + 4;
                let headers = String::from_utf8_lossy(&bytes[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .or_else(|| line.strip_prefix("Content-Length:"))
                    })
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .ok_or_else(|| "response content-length is missing".to_owned())?;
                response_end = Some(header_end + content_length);
            }
        }
        if response_end.is_some_and(|end| bytes.len() >= end) {
            return String::from_utf8(bytes).map_err(|error| format!("response UTF-8: {error}"));
        }
    }
}

fn sha256_fingerprint(path: &Path) -> String {
    let leaf = certificates(path)
        .into_iter()
        .next()
        .expect("leaf certificate must exist");
    hex::encode(Sha256::digest(leaf.as_ref()))
}

fn test_config(database_url: &str) -> Config {
    Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        redis_url: None,
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        enable_setup_wizard: false,
        ..Config::default()
    }
}

struct SeededMachine {
    organization_id: String,
    application_id: String,
    constraint_id: String,
}

async fn seed_machine(pool: &PgPool, certificate: &Path, suffix_label: &str) -> SeededMachine {
    let suffix = format!("{suffix_label}-{}", Uuid::new_v4().simple());
    let organization = db::create_organization(
        pool,
        &format!("negative-org-{suffix}"),
        "Machine Negative Organization",
        "customer",
    )
    .await
    .expect("organization must be created");
    let user = db::create_user(
        pool,
        &format!("negative-owner-{suffix}"),
        &format!("negative-owner-{suffix}@example.test"),
        None,
    )
    .await
    .expect("owner must be created");
    let owner = db::get_principal_by_ref(pool, "user", &user.id)
        .await
        .expect("owner principal lookup must succeed")
        .expect("owner principal must exist");
    db::upsert_organization_membership(
        pool,
        &organization.id,
        &owner.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("owner membership must be created");
    let application = db::create_application_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        &CreateApplicationRequest {
            slug: format!("negative-app-{suffix}"),
            name: "Machine Negative Application".to_owned(),
            description: None,
            kind: "api".to_owned(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await
    .expect("application must be created");
    let device = db::create_device_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        db::CreateDeviceParams {
            device_id: &format!("negative-device-{suffix}"),
            display_name: "Machine Negative Device",
            organization_id: Some(&organization.id),
        },
    )
    .await
    .expect("device must be created");
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: Some(&organization.id),
            trust_domain: "example.test",
            workload_path: "/workload/negative",
            uri_san: "spiffe://example.test/workload/negative",
            certificate_sha256: &sha256_fingerprint(certificate),
            not_before: (Utc::now() - ChronoDuration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + ChronoDuration::hours(1)).naive_utc(),
        },
    )
    .await
    .expect("certificate binding must be created");
    let constraint = db::create_machine_certificate_application_constraint(
        pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &binding.id,
            application_id: &application.id,
            organization_id: &organization.id,
            allowed_scopes: &[MACHINE_PROBE_SCOPE.to_owned()],
            allowed_audiences: &[MACHINE_PROBE_AUDIENCE.to_owned()],
        },
    )
    .await
    .expect("application constraint must be created");
    SeededMachine {
        organization_id: organization.id,
        application_id: application.id,
        constraint_id: constraint.id,
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn machine_runtime_negative_matrix_fails_closed() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must explicitly name PostgreSQL 17");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("PostgreSQL test database must be reachable");
    db::run_migrations(&pool)
        .await
        .expect("test database migrations must succeed");

    let fixture = CertificateFixture::new();
    let (server_ca, server_ca_key) = fixture.ca("server");
    let (machine_ca, machine_ca_key) = fixture.ca("machine");
    let (other_ca, other_ca_key) = fixture.ca("other");
    let (server_certificate, server_key) = fixture.leaf(
        "server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (valid_certificate, valid_key) = fixture.leaf(
        "valid-client",
        &machine_ca,
        &machine_ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/negative",
    );
    let (other_ca_certificate, other_ca_client_key) = fixture.leaf(
        "other-ca-client",
        &other_ca,
        &other_ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/negative",
    );
    let seeded = seed_machine(&pool, &valid_certificate, "primary").await;
    let unconstrained_application = Uuid::new_v4().to_string();
    let (address, server_task) =
        start_machine_server(&database_url, &server_certificate, &server_key, &machine_ca).await;
    let base_path = format!(
        "/v1/machine/organizations/{}/applications/{}/probe",
        seeded.organization_id, seeded.application_id
    );
    let unconstrained_path = format!(
        "/v1/machine/organizations/{}/applications/{}/probe",
        seeded.organization_id, unconstrained_application
    );

    let valid = machine_request(
        address,
        &server_ca,
        Some(&valid_certificate),
        Some(&valid_key),
        &base_path,
    )
    .await
    .expect("valid machine request must complete");
    assert!(valid.starts_with("HTTP/1.1 200 OK"));
    assert!(!valid.contains("forged"));

    let missing_scope = machine_request(
        address,
        &server_ca,
        Some(&valid_certificate),
        Some(&valid_key),
        &unconstrained_path,
    )
    .await
    .expect("missing operation constraint must return an HTTP response");
    assert!(missing_scope.starts_with("HTTP/1.1 403 Forbidden"));

    let wrong_organization = machine_request(
        address,
        &server_ca,
        Some(&valid_certificate),
        Some(&valid_key),
        &format!(
            "/v1/machine/organizations/{}/applications/{}/probe",
            Uuid::new_v4(),
            seeded.application_id
        ),
    )
    .await
    .expect("cross organization request must return an HTTP response");
    assert!(wrong_organization.starts_with("HTTP/1.1 403 Forbidden"));

    assert!(
        machine_request(
            address,
            &server_ca,
            Some(&other_ca_certificate),
            Some(&other_ca_client_key),
            &base_path,
        )
        .await
        .is_err(),
        "client certificate from another CA must fail TLS handshake"
    );
    assert!(machine_request(address, &server_ca, None, None, &base_path)
        .await
        .is_err());
    let mut reused = open_machine_stream(
        address,
        &server_ca,
        Some(&valid_certificate),
        Some(&valid_key),
    )
    .await
    .expect("valid connection must open for reuse test");
    let first = keep_alive_request(&mut reused, &base_path)
        .await
        .expect("first reused request must complete");
    assert!(first.starts_with("HTTP/1.1 200 OK"));
    db::revoke_machine_certificate_application_constraint(
        &pool,
        &seeded.constraint_id,
        Some("negative matrix revoke"),
    )
    .await
    .expect("constraint revoke must succeed");
    let second = keep_alive_request(&mut reused, &base_path)
        .await
        .expect("reused connection must receive a denial response");
    assert!(second.starts_with("HTTP/1.1 403 Forbidden"));
    drop(reused);
    let revoked_new_connection = machine_request(
        address,
        &server_ca,
        Some(&valid_certificate),
        Some(&valid_key),
        &base_path,
    )
    .await
    .expect("revoked connection must receive an HTTP denial");
    assert!(revoked_new_connection.starts_with("HTTP/1.1 403 Forbidden"));

    server_task.abort();
    let _ = server_task.await;
}
