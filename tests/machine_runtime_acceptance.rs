//! Real machine listener and application-constraint acceptance against PostgreSQL 17.
//!
//! This test is intentionally ignored during the default workspace run. It needs an
//! explicit disposable PostgreSQL database and OpenSSL. It starts public and machine
//! routers on separate loopback listeners and exercises the real TLS/request path.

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
use tokio_rustls::TlsConnector;
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-machine-runtime-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create certificate fixture directory");
        Self { path }
    }

    fn generate_ca(&self) -> (PathBuf, PathBuf) {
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
            "/CN=Keylo machine runtime CA",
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

    fn generate_leaf(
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
        .expect("write certificate extension file");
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

fn client_config(
    ca: &Path,
    client_certificate: Option<&Path>,
    client_key: Option<&Path>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in pem_certificates(ca) {
        roots.add(certificate).expect("add CA root");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration")
            .with_root_certificates(roots);
    let config = match (client_certificate, client_key) {
        (Some(certificate), Some(key)) => builder
            .with_client_auth_cert(pem_certificates(certificate), pem_private_key(key))
            .expect("client certificate configuration"),
        (None, None) => builder.with_no_client_auth(),
        _ => panic!("client certificate and key must be supplied together"),
    };
    Arc::new(config)
}

async fn start_servers(
    routers: startup::RuntimeRouters,
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> (SocketAddr, SocketAddr, JoinHandle<()>, JoinHandle<()>) {
    let public_listener = tokio::net::TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
        .await
        .expect("public listener must bind");
    let public_addr = public_listener.local_addr().expect("public address");
    let machine_config =
        keylo::mtls::MtlsConfig::from_settings(keylo::mtls::MtlsSettings::enabled(
            server_certificate,
            server_key,
            client_ca,
            SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
        ))
        .expect("machine mTLS config must build");
    let machine_listener = MachineMtlsListener::bind(
        machine_config.settings().listen_addr,
        machine_config
            .server_config()
            .expect("machine config enabled"),
    )
    .await
    .expect("machine listener must bind");
    let machine_addr = machine_listener.local_addr().expect("machine address");
    let public_task = tokio::spawn(async move {
        let _ = axum::serve(
            public_listener,
            routers
                .public
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let machine_task = tokio::spawn(async move {
        let _ = axum::serve(
            machine_listener,
            routers
                .machine
                .into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
        )
        .await;
    });
    (public_addr, machine_addr, public_task, machine_task)
}

async fn machine_request(
    address: SocketAddr,
    ca: &Path,
    certificate: Option<&Path>,
    key: Option<&Path>,
    organization_id: &str,
    application_id: &str,
) -> Result<Vec<u8>, String> {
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
    timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .map_err(|error| format!("read timeout: {error}"))?
        .map_err(|error| format!("read: {error}"))?;
    Ok(response)
}

fn sha256_fingerprint(path: &Path) -> String {
    let leaf = pem_certificates(path)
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

async fn seed_machine_fixture(pool: &PgPool, certificate: &Path) -> (String, String, String) {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = db::create_organization(
        pool,
        &format!("machine-runtime-{suffix}"),
        "Machine Runtime Organization",
        "customer",
    )
    .await
    .expect("organization creation must succeed");
    let user = db::create_user(
        pool,
        &format!("machine-runtime-owner-{suffix}"),
        &format!("machine-runtime-owner-{suffix}@example.test"),
        None,
    )
    .await
    .expect("owner creation must succeed");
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
    .expect("owner membership must succeed");
    let application = db::create_application_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        &CreateApplicationRequest {
            slug: format!("machine-runtime-{suffix}"),
            name: "Machine Runtime Application".to_owned(),
            description: None,
            kind: "api".to_owned(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await
    .expect("application creation must succeed");
    let device = db::create_device_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        db::CreateDeviceParams {
            device_id: &format!("machine-runtime-device-{suffix}"),
            display_name: "Machine Runtime Device",
            organization_id: Some(&organization.id),
        },
    )
    .await
    .expect("device creation must succeed");
    let uri = "spiffe://example.test/workload/runtime";
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: Some(&organization.id),
            trust_domain: "example.test",
            workload_path: "/workload/runtime",
            uri_san: uri,
            certificate_sha256: &sha256_fingerprint(certificate),
            not_before: (Utc::now() - ChronoDuration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + ChronoDuration::hours(1)).naive_utc(),
        },
    )
    .await
    .expect("certificate binding must succeed");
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
    .expect("application constraint must succeed");
    (organization.id, application.id, constraint.id)
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn machine_runtime_accepts_verified_workload_and_fails_closed_after_revoke() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must explicitly name PostgreSQL 17");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("PostgreSQL test database must be reachable");
    db::run_migrations(&pool)
        .await
        .expect("test database migrations must succeed");
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.generate_ca();
    let (server_certificate, server_key) =
        fixture.generate_leaf("server", &ca, &ca_key, "serverAuth", "DNS:localhost");
    let (client_certificate, client_key) = fixture.generate_leaf(
        "client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/runtime",
    );
    let (organization_id, application_id, constraint_id) =
        seed_machine_fixture(&pool, &client_certificate).await;
    let routers = startup::init_runtime_routers_with_db(test_config(&database_url), &database_url)
        .await
        .expect("runtime routers must initialize");
    let (public_addr, machine_addr, public_task, machine_task) =
        start_servers(routers, &server_certificate, &server_key, &ca).await;

    let public_response = reqwest::get(format!(
        "http://{public_addr}/v1/machine/organizations/{organization_id}/applications/{application_id}/probe"
    ))
    .await
    .expect("public request must complete");
    assert_eq!(public_response.status(), reqwest::StatusCode::UNAUTHORIZED);

    let response = machine_request(
        machine_addr,
        &ca,
        Some(&client_certificate),
        Some(&client_key),
        &organization_id,
        &application_id,
    )
    .await
    .expect("valid machine request must complete");
    let response = String::from_utf8(response).expect("machine response must be UTF-8");
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.contains("\"principal_type\":\"device\""));
    assert!(response.contains(&format!("\"organization_id\":\"{organization_id}\"")));
    assert!(response.contains(&format!("\"application_id\":\"{application_id}\"")));
    assert!(!response.contains("forged"));

    let missing = machine_request(
        machine_addr,
        &ca,
        None,
        None,
        &organization_id,
        &application_id,
    )
    .await;
    assert!(
        missing.is_err(),
        "missing client certificate must fail closed"
    );

    let invalid_certificate = fixture.generate_leaf(
        "invalid-client",
        &ca,
        &ca_key,
        "clientAuth",
        "DNS:workload.example.test",
    );
    let invalid = machine_request(
        machine_addr,
        &ca,
        Some(&invalid_certificate.0),
        Some(&invalid_certificate.1),
        &organization_id,
        &application_id,
    )
    .await;
    assert!(invalid.is_err(), "invalid URI SAN must fail closed");

    let revoked_constraint = db::revoke_machine_certificate_application_constraint(
        &pool,
        &constraint_id,
        Some("runtime acceptance revoke"),
    )
    .await
    .expect("constraint revoke must succeed");
    let constraint_after =
        db::get_machine_certificate_application_constraint(&pool, &constraint_id)
            .await
            .expect("constraint lookup must succeed")
            .expect("constraint must remain for lifecycle evidence");
    assert!(
        revoked_constraint && constraint_after.status == "revoked",
        "constraint revoke must update one row, got status {}",
        constraint_after.status
    );
    let revoked = machine_request(
        machine_addr,
        &ca,
        Some(&client_certificate),
        Some(&client_key),
        &organization_id,
        &application_id,
    )
    .await
    .expect("revoked request must receive an HTTP response");
    let revoked = String::from_utf8(revoked).expect("revoked response must be UTF-8");
    assert!(
        revoked.starts_with("HTTP/1.1 403 Forbidden"),
        "revoked response was: {revoked}"
    );

    public_task.abort();
    machine_task.abort();
    let _ = public_task.await;
    let _ = machine_task.await;
}
