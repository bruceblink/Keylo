use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::{
    config::Config,
    db,
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr},
    routes::machine_workload::{MACHINE_BOUND_RESOURCE_AUDIENCE, MACHINE_BOUND_RESOURCE_SCOPE},
    startup,
};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use serde_json::Value;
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

pub struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-certificate-bound-token-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("certificate fixture directory must be created");
        Self { path }
    }

    pub fn ca(&self) -> (PathBuf, PathBuf) {
        let certificate = self.path.join("ca.pem");
        let key = self.path.join("ca-key.pem");
        openssl([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            "/CN=Keylo certificate-bound CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path(&key),
            "-out",
            path(&certificate),
        ]);
        (certificate, key)
    }

    pub fn leaf(
        &self,
        name: &str,
        ca: &Path,
        ca_key: &Path,
        usage: &str,
        san: &str,
    ) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.pem"));
        let key = self.path.join(format!("{name}-key.pem"));
        let csr = self.path.join(format!("{name}.csr"));
        let extensions = self.path.join(format!("{name}.ext"));
        fs::write(
            &extensions,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=critical,{usage}\nsubjectAltName={san}\n"
            ),
        )
        .expect("certificate extensions must be written");
        openssl([
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            path(&key),
            "-out",
            path(&csr),
        ]);
        openssl([
            "x509",
            "-req",
            "-in",
            path(&csr),
            "-CA",
            path(ca),
            "-CAkey",
            path(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            path(&extensions),
            "-out",
            path(&certificate),
        ]);
        (certificate, key)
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

fn openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL must be installed for this acceptance test");
    assert!(status.success(), "OpenSSL command failed");
}

fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("certificate must be readable"))
        .collect::<Result<Vec<_>, _>>()
        .expect("certificate PEM must decode")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("private key must be readable"))
        .expect("private key PEM must decode")
}

pub fn certificate_sha256(path: &Path) -> String {
    let certificate = certificates(path)
        .into_iter()
        .next()
        .expect("leaf certificate must exist");
    hex::encode(Sha256::digest(certificate.as_ref()))
}

fn client_config(ca: &Path, certificate: Option<&Path>, key: Option<&Path>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(ca) {
        roots.add(certificate).expect("CA root must be accepted");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration must build")
            .with_root_certificates(roots);
    let config = match (certificate, key) {
        (Some(certificate), Some(key)) => builder
            .with_client_auth_cert(certificates(certificate), private_key(key))
            .expect("client certificate configuration must build"),
        (None, None) => builder.with_no_client_auth(),
        _ => panic!("client certificate and key are both required"),
    };
    Arc::new(config)
}

pub async fn start_servers(
    routers: startup::RuntimeRouters,
    server_certificate: &Path,
    server_key: &Path,
    ca: &Path,
) -> (SocketAddr, SocketAddr, JoinHandle<()>, JoinHandle<()>) {
    let public_listener = tokio::net::TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
        .await
        .expect("public listener must bind");
    let public_addr = public_listener
        .local_addr()
        .expect("public address must exist");
    let mtls = keylo::mtls::MtlsConfig::from_settings(keylo::mtls::MtlsSettings::enabled(
        server_certificate,
        server_key,
        ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    ))
    .expect("mTLS server configuration must build");
    let machine_listener = MachineMtlsListener::bind(
        mtls.settings().listen_addr,
        mtls.server_config().expect("mTLS must be enabled"),
    )
    .await
    .expect("machine listener must bind");
    let machine_addr = machine_listener
        .local_addr()
        .expect("machine address must exist");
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

pub struct MachineHttpRequest<'a> {
    method: &'a str,
    path: &'a str,
    token: Option<&'a str>,
    body: Option<&'a str>,
    content_type: &'a str,
}

impl<'a> MachineHttpRequest<'a> {
    pub fn new(
        method: &'a str,
        path: &'a str,
        token: Option<&'a str>,
        body: Option<&'a str>,
    ) -> Self {
        Self {
            method,
            path,
            token,
            body,
            content_type: if path == "/v1/machine/oauth/token" {
                "application/x-www-form-urlencoded"
            } else {
                "application/json"
            },
        }
    }
}

pub async fn machine_http(
    address: SocketAddr,
    ca: &Path,
    certificate: Option<&Path>,
    key: Option<&Path>,
    request: MachineHttpRequest<'_>,
) -> Result<String, String> {
    let connector = TlsConnector::from(client_config(ca, certificate, key));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    let server_name =
        ServerName::try_from(String::from("localhost")).map_err(|error| error.to_string())?;
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| error.to_string())?;
    let body = request.body.unwrap_or("");
    let authorization = request
        .token
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{authorization}Content-Type: {}\r\nContent-Length: {}\r\n\r\n{body}",
        request.method,
        request.path,
        request.content_type,
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    String::from_utf8(response).map_err(|error| error.to_string())
}

pub fn response_json(response: &str) -> Value {
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    serde_json::from_str(body).expect("HTTP response body must be JSON")
}

pub fn jwt_payload(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("JWT must have a payload");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload must decode");
    serde_json::from_slice(&bytes).expect("JWT payload must be JSON")
}

pub fn test_config(database_url: &str) -> Config {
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

pub async fn seed_service(pool: &PgPool, certificate_auth_required: bool) -> (String, String) {
    let suffix = Uuid::new_v4().simple().to_string();
    let service_id = format!("certificate-bound-{suffix}");
    let secret = "CertificateBoundSecret#123".to_owned();
    let scopes = vec![MACHINE_BOUND_RESOURCE_SCOPE.to_owned(), "read".to_owned()];
    let audiences = vec![MACHINE_BOUND_RESOURCE_AUDIENCE.to_owned()];
    db::create_service_client_with_certificate_requirement(
        pool,
        db::CreateServiceClientParams {
            service_id: &service_id,
            service_secret: &secret,
            name: "Certificate-bound acceptance service",
            description: None,
            organization_id: None,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
            integration_type: "acceptance",
            introspection_allowed: true,
            token_ttl_seconds: Some(300),
            owner: None,
            contact: None,
        },
        certificate_auth_required,
    )
    .await
    .expect("service client must be created");
    (service_id, secret)
}
