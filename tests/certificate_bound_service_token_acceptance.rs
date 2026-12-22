//! HTTP acceptance for the opt-in certificate-bound service token slice.
//!
//! The test is ignored by default. It needs a disposable PostgreSQL 17 database
//! and a local OpenSSL binary. The public service-token route and the isolated
//! machine mTLS route are started on separate loopback listeners.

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
use serde_json::{json, Value};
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
            "keylo-certificate-bound-token-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("certificate fixture directory must be created");
        Self { path }
    }

    fn ca(&self) -> (PathBuf, PathBuf) {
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

    fn leaf(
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

async fn start_servers(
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

struct MachineHttpRequest<'a> {
    method: &'a str,
    path: &'a str,
    token: Option<&'a str>,
    body: Option<&'a str>,
}

impl<'a> MachineHttpRequest<'a> {
    fn new(method: &'a str, path: &'a str, token: Option<&'a str>, body: Option<&'a str>) -> Self {
        Self {
            method,
            path,
            token,
            body,
        }
    }
}

async fn machine_http(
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
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        request.method,
        request.path,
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

fn response_json(response: &str) -> Value {
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    serde_json::from_str(body).expect("HTTP response body must be JSON")
}

fn jwt_payload(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("JWT must have a payload");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload must decode");
    serde_json::from_slice(&bytes).expect("JWT payload must be JSON")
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

async fn seed_service(pool: &PgPool) -> (String, String) {
    let suffix = Uuid::new_v4().simple().to_string();
    let service_id = format!("certificate-bound-{suffix}");
    let secret = "CertificateBoundSecret#123".to_owned();
    let scopes = vec![MACHINE_BOUND_RESOURCE_SCOPE.to_owned()];
    let audiences = vec![MACHINE_BOUND_RESOURCE_AUDIENCE.to_owned()];
    db::create_service_client(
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
    )
    .await
    .expect("service client must be created");
    (service_id, secret)
}

#[tokio::test]
#[ignore = "requires local Docker PostgreSQL 17 and OpenSSL"]
async fn certificate_bound_service_token_http_matrix() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must explicitly name PostgreSQL 17");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("PostgreSQL 17 must be reachable");
    db::run_migrations(&pool)
        .await
        .expect("migrations must succeed");
    let (service_id, secret) = seed_service(&pool).await;
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (server_certificate, server_key) =
        fixture.leaf("server", &ca, &ca_key, "serverAuth", "DNS:localhost");
    let (client_a, client_a_key) = fixture.leaf(
        "client-a",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/a",
    );
    let (client_b, client_b_key) = fixture.leaf(
        "client-b",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/b",
    );
    let routers = startup::init_runtime_routers_with_db(test_config(&database_url), &database_url)
        .await
        .expect("runtime routers must initialize");
    let (public_addr, machine_addr, public_task, machine_task) =
        start_servers(routers, &server_certificate, &server_key, &ca).await;
    let request = json!({"service_id": service_id, "service_secret": secret, "audience": MACHINE_BOUND_RESOURCE_AUDIENCE, "scope": MACHINE_BOUND_RESOURCE_SCOPE});
    let issued = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new(
            "POST",
            "/v1/machine/service-token",
            None,
            Some(&request.to_string()),
        ),
    )
    .await
    .expect("valid mTLS token request must complete");
    assert!(
        issued.starts_with("HTTP/1.1 200"),
        "issued response: {issued}"
    );
    let bound_token = response_json(&issued)["access_token"]
        .as_str()
        .expect("token response must contain access_token")
        .to_owned();
    let claims = jwt_payload(&bound_token);
    assert_eq!(claims["aud"], MACHINE_BOUND_RESOURCE_AUDIENCE);
    assert_eq!(claims["cnf"]["x5t#S256"].as_str().map(str::len), Some(43));
    let resource = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new(
            "GET",
            "/v1/machine/bound-resource",
            Some(&bound_token),
            None,
        ),
    )
    .await
    .expect("bound resource request must complete");
    assert!(
        resource.starts_with("HTTP/1.1 200"),
        "resource response: {resource}"
    );
    let public_client = reqwest::Client::new();
    let public = public_client
        .post(format!("http://{public_addr}/v1/service/token"))
        .json(&request)
        .send()
        .await
        .expect("public token request must complete");
    assert_eq!(public.status(), reqwest::StatusCode::OK);
    let public_token = public
        .json::<Value>()
        .await
        .expect("public token JSON must decode")["access_token"]
        .as_str()
        .expect("public token must contain access_token")
        .to_owned();
    assert!(
        jwt_payload(&public_token).get("cnf").is_none(),
        "public service token must not be certificate-bound"
    );
    let public_on_machine = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new(
            "GET",
            "/v1/machine/bound-resource",
            Some(&public_token),
            None,
        ),
    )
    .await
    .expect("public token resource request must complete");
    assert!(
        public_on_machine.starts_with("HTTP/1.1 401")
            || public_on_machine.starts_with("HTTP/1.1 403")
    );
    let wrong_audience = json!({"service_id": request["service_id"], "service_secret": request["service_secret"], "audience": "wrong-audience", "scope": MACHINE_BOUND_RESOURCE_SCOPE});
    let wrong_scope = json!({"service_id": request["service_id"], "service_secret": request["service_secret"], "audience": MACHINE_BOUND_RESOURCE_AUDIENCE, "scope": "wrong-scope"});
    for invalid in [wrong_audience, wrong_scope] {
        let response = machine_http(
            machine_addr,
            &ca,
            Some(&client_a),
            Some(&client_a_key),
            MachineHttpRequest::new(
                "POST",
                "/v1/machine/service-token",
                None,
                Some(&invalid.to_string()),
            ),
        )
        .await
        .expect("invalid token request must complete");
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "invalid request response: {response}"
        );
    }
    let stolen_without_certificate = machine_http(
        machine_addr,
        &ca,
        None,
        None,
        MachineHttpRequest::new(
            "GET",
            "/v1/machine/bound-resource",
            Some(&bound_token),
            None,
        ),
    )
    .await;
    assert!(
        stolen_without_certificate.is_err(),
        "machine listener must reject a bearer without mTLS"
    );
    let issued_b = machine_http(
        machine_addr,
        &ca,
        Some(&client_b),
        Some(&client_b_key),
        MachineHttpRequest::new(
            "POST",
            "/v1/machine/service-token",
            None,
            Some(&request.to_string()),
        ),
    )
    .await
    .expect("second certificate token request must complete");
    let token_b = response_json(&issued_b)["access_token"]
        .as_str()
        .expect("second token must exist")
        .to_owned();
    let mismatch = machine_http(
        machine_addr,
        &ca,
        Some(&client_a),
        Some(&client_a_key),
        MachineHttpRequest::new("GET", "/v1/machine/bound-resource", Some(&token_b), None),
    )
    .await
    .expect("certificate mismatch request must complete");
    assert!(
        mismatch.starts_with("HTTP/1.1 401") || mismatch.starts_with("HTTP/1.1 403"),
        "mismatch response: {mismatch}"
    );
    public_task.abort();
    machine_task.abort();
    let _ = public_task.await;
    let _ = machine_task.await;
}
