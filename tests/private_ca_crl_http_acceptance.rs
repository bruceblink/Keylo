//! Fresh PostgreSQL 17 HTTP acceptance for verified CRL delivery.
//!
//! The route accepts public DER supplied by an external signer, binds it to
//! the current metadata snapshot, verifies the issuer signature, and returns
//! public PEM. No private key, CSR, or certificate bytes are persisted.

use axum::{http::header, http::StatusCode};
use axum_test::TestServer;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use keylo::{config::Config, db, models::RecordCertificateParams, startup};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "private-ca-crl-http-machine";
const ADMIN_CLIENT_SECRET: &str = "PrivateCaCrlHttpMachine#123";

struct Fixture {
    server: TestServer,
    username: String,
    password: String,
    organization_id: String,
    pool: PgPool,
}

async fn setup() -> Fixture {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("CRL HTTP acceptance requires TEST_DATABASE_URL");
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("private-ca-crl-http-{suffix}");
    let password = "PrivateCaCrlHttpHuman#123".to_owned();
    let organization_id = format!("private-ca-crl-http-org-{suffix}");
    let config = Config {
        environment: "test".to_owned(),
        database_url: database_url.clone(),
        redis_url: None,
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.clone()),
        mfa_require_for_admins: false,
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        ADMIN_CLIENT_SECRET,
    )
    .await
    .expect("CRL HTTP router must initialize");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("CRL HTTP pool must initialize");
    create_organization(&pool, &organization_id, &suffix).await;
    Fixture {
        server: TestServer::new(app),
        username,
        password,
        organization_id,
        pool,
    }
}

async fn create_organization(pool: &PgPool, organization_id: &str, suffix: &str) {
    let tenant_id = format!("private-ca-crl-http-tenant-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Private CA CRL HTTP tenant")
    .execute(pool)
    .await
    .expect("CRL HTTP tenant must be created");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Private CA CRL HTTP organization")
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("CRL HTTP organization must be created");
}

async fn human_token(fixture: &Fixture) -> String {
    let response = fixture
        .server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": fixture.username,
            "client_secret": fixture.password
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("human token must be returned")
        .to_owned()
}

async fn machine_token(fixture: &Fixture) -> String {
    let response = fixture
        .server
        .post("/v1/admin/token")
        .json(&json!({
            "client_id": ADMIN_CLIENT_ID,
            "client_secret": ADMIN_CLIENT_SECRET
        }))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("machine token must be returned")
        .to_owned()
}

async fn post_json(server: &TestServer, path: &str, token: &str, body: Value) -> Value {
    let response = server
        .post(path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&body)
        .await;
    response.assert_status_ok();
    response.json()
}

async fn create_revoked_certificate(
    fixture: &Fixture,
    human: &str,
    label: &str,
    serial: &str,
) -> String {
    let domain = post_json(
        &fixture.server,
        "/v1/admin/private-ca/trust-domains",
        human,
        json!({
            "organization_id": fixture.organization_id,
            "name": format!("crl-delivery-{label}.test")
        }),
    )
    .await;
    let domain_id = domain["id"].as_str().expect("CRL domain id").to_owned();
    let profile = post_json(
        &fixture.server,
        "/v1/admin/private-ca/profiles",
        human,
        json!({
            "trust_domain_id": domain_id,
            "name": format!("crl-delivery-profile-{label}"),
            "version": 1,
            "profile_type": "machine"
        }),
    )
    .await;
    let profile_id = profile["id"].as_str().expect("CRL profile id");
    fixture
        .server
        .post(&format!(
            "/v1/admin/private-ca/profiles/{profile_id}/activate"
        ))
        .add_header("Authorization", format!("Bearer {human}"))
        .await
        .assert_status_ok();
    let provider = post_json(
        &fixture.server,
        "/v1/admin/private-ca/issuers",
        human,
        json!({
            "trust_domain_id": domain_id,
            "name": format!("crl-delivery-provider-{label}"),
            "provider_type": "synthetic"
        }),
    )
    .await;
    let enrollment = post_json(
        &fixture.server,
        "/v1/admin/private-ca/enrollments",
        human,
        json!({
            "trust_domain_id": domain_id,
            "profile_id": profile_id,
            "issuer_provider_id": provider["id"],
            "subject": format!("spiffe://{label}.test/workload/crl"),
            "idempotency_key": format!("crl-delivery-enrollment-{label}")
        }),
    )
    .await;
    let order = post_json(
        &fixture.server,
        "/v1/admin/private-ca/orders",
        human,
        json!({
            "enrollment_id": enrollment["id"],
            "request_digest": "44".repeat(32),
            "idempotency_key": format!("crl-delivery-order-{label}")
        }),
    )
    .await;
    let subject = format!("spiffe://{label}.test/workload/crl");
    let now = Utc::now().naive_utc();
    let certificate_sha256 = if serial == "01" {
        "cc".repeat(32)
    } else {
        "dd".repeat(32)
    };
    let issued = db::private_ca::record_issued_certificate(
        &fixture.pool,
        RecordCertificateParams {
            order_id: order["id"].as_str().expect("CRL order id"),
            serial_number: serial,
            certificate_sha256: &certificate_sha256,
            subject: &subject,
            not_before: now - Duration::minutes(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await
    .expect("CRL certificate metadata must be recorded");
    db::private_ca::revoke_certificate(
        &fixture.pool,
        keylo::models::RevokeCertificateParams {
            certificate_id: &issued.id,
            reason: "keyCompromise",
        },
    )
    .await
    .expect("CRL certificate metadata must be revoked")
    .expect("CRL revocation must be recorded");
    domain_id
}

struct OpenSslCrlFixture {
    directory: PathBuf,
}

impl OpenSslCrlFixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-private-ca-crl-http-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("private OpenSSL directory must be created");
        fs::create_dir(directory.join("newcerts")).expect("newcerts directory must be created");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .expect("OpenSSL directory must be private");
        }
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn generate(&self, last_update: Option<&str>, next_update: Option<&str>) -> (Vec<u8>, Vec<u8>) {
        let key = self.path("ca.key.pem");
        let certificate = self.path("ca.cert.pem");
        run_openssl(
            "generate HTTP CRL CA",
            &[
                "req".to_owned(),
                "-x509".to_owned(),
                "-newkey".to_owned(),
                "rsa:2048".to_owned(),
                "-nodes".to_owned(),
                "-sha256".to_owned(),
                "-days".to_owned(),
                "3650".to_owned(),
                "-subj".to_owned(),
                "/C=US/O=Keylo Test/CN=HTTP CRL CA".to_owned(),
                "-keyout".to_owned(),
                path_arg(&key),
                "-out".to_owned(),
                path_arg(&certificate),
            ],
        );
        fs::write(self.path("serial"), "1000\n").expect("serial file must be written");
        fs::write(self.path("crlnumber"), "1000\n").expect("CRL number must be written");
        fs::write(
            self.path("index.txt"),
            "R\t291231235959Z\t261220000000Z,keyCompromise\t01\tunknown\t/C=US/O=Keylo Test/CN=Revoked HTTP\n",
        )
        .expect("index file must be written");
        let config = self.path("openssl.cnf");
        fs::write(
            &config,
            format!(
                "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {}\nnew_certs_dir = {}\ncertificate = {}\nprivate_key = {}\nserial = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 7\ncrl_extensions = crl_ext\n[ crl_ext ]\nauthorityKeyIdentifier = keyid:always\n",
                path_arg(&self.path("index.txt")),
                path_arg(&self.path("newcerts")),
                path_arg(&certificate),
                path_arg(&key),
                path_arg(&self.path("serial")),
                path_arg(&self.path("crlnumber")),
            ),
        )
        .expect("OpenSSL config must be written");

        let crl_pem = self.path("crl.pem");
        let mut arguments = vec![
            "ca".to_owned(),
            "-config".to_owned(),
            path_arg(&config),
            "-gencrl".to_owned(),
            "-batch".to_owned(),
        ];
        if let Some(value) = last_update {
            arguments.push("-crl_lastupdate".to_owned());
            arguments.push(value.to_owned());
        }
        if let Some(value) = next_update {
            arguments.push("-crl_nextupdate".to_owned());
            arguments.push(value.to_owned());
        }
        arguments.push("-out".to_owned());
        arguments.push(path_arg(&crl_pem));
        run_openssl("generate HTTP CRL", &arguments);

        let crl_der = self.path("crl.der");
        run_openssl(
            "convert HTTP CRL to DER",
            &[
                "crl".to_owned(),
                "-in".to_owned(),
                path_arg(&crl_pem),
                "-outform".to_owned(),
                "DER".to_owned(),
                "-out".to_owned(),
                path_arg(&crl_der),
            ],
        );
        let issuer_der = self.path("issuer.der");
        run_openssl(
            "convert HTTP CRL issuer to DER",
            &[
                "x509".to_owned(),
                "-in".to_owned(),
                path_arg(&certificate),
                "-outform".to_owned(),
                "DER".to_owned(),
                "-out".to_owned(),
                path_arg(&issuer_der),
            ],
        );
        (
            fs::read(crl_der).expect("HTTP CRL DER must be readable"),
            fs::read(issuer_der).expect("HTTP CRL issuer DER must be readable"),
        )
    }
}

impl Drop for OpenSslCrlFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("temporary OpenSSL path must be UTF-8")
        .to_owned()
}

fn run_openssl(operation: &str, arguments: &[String]) {
    let status = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}

fn valid_body(crl_der: &[u8], issuer_der: &[u8]) -> Value {
    json!({
        "crl_der_base64": STANDARD.encode(crl_der),
        "issuer_certificate_der_base64": STANDARD.encode(issuer_der)
    })
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn private_ca_http_delivers_verified_crl_pem_with_human_boundary() {
    let fixture = setup().await;
    let human = human_token(&fixture).await;
    let machine = machine_token(&fixture).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let domain_a = create_revoked_certificate(&fixture, &human, &format!("a-{suffix}"), "01").await;
    let domain_b = create_revoked_certificate(&fixture, &human, &format!("b-{suffix}"), "02").await;
    let path_a = format!("/v1/admin/private-ca/trust-domains/{domain_a}/crl/delivery");
    let current_crl = OpenSslCrlFixture::new();
    let (current_der, current_issuer_der) = current_crl.generate(None, None);
    let current_body = valid_body(&current_der, &current_issuer_der);

    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .json(&current_body)
            .await
            .status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {machine}"))
            .json(&current_body)
            .await
            .status_code(),
        StatusCode::FORBIDDEN
    );
    let response = fixture
        .server
        .post(&path_a)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&current_body)
        .await;
    response.assert_status_ok();
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-pem-file"
    );
    let body = response.text();
    assert!(body.starts_with("-----BEGIN X509 CRL-----\n"));
    assert!(!body.contains("PRIVATE KEY"));

    let path_b = format!("/v1/admin/private-ca/trust-domains/{domain_b}/crl/delivery");
    assert_eq!(
        fixture
            .server
            .post(&path_b)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&current_body)
            .await
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    let mut tampered = current_body.clone();
    tampered["crl_der_base64"] = json!(STANDARD.encode([current_der.as_slice(), &[0]].concat()));
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&tampered)
            .await
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    let mut wrong_issuer = current_body.clone();
    wrong_issuer["issuer_certificate_der_base64"] =
        json!(STANDARD.encode(include_bytes!("fixtures/root.der")));
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&wrong_issuer)
            .await
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    let mut unknown_field = current_body.clone();
    unknown_field["unexpected"] = json!(true);
    assert_eq!(
        fixture
            .server
            .post(&path_a)
            .add_header("Authorization", format!("Bearer {human}"))
            .json(&unknown_field)
            .await
            .status_code(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let stale_crl = OpenSslCrlFixture::new();
    let (stale_der, stale_issuer_der) =
        stale_crl.generate(Some("20200101000000Z"), Some("20200108000000Z"));
    let stale_response = fixture
        .server
        .post(&path_a)
        .add_header("Authorization", format!("Bearer {human}"))
        .json(&valid_body(&stale_der, &stale_issuer_der))
        .await;
    assert_eq!(stale_response.status_code(), StatusCode::BAD_REQUEST);
    assert!(
        !stale_response.text().contains("BEGIN X509 CRL"),
        "stale CRL must not return a PEM body"
    );
}
