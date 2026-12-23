//! Cross-language TLS acceptance against the real Keylo binary.
//!
//! This ignored test uses only loopback, temporary test certificates, and one
//! disposable PostgreSQL database. It checks explicit server trust and name
//! validation for Go, Rust, and Java clients, then exercises the real machine
//! mTLS listener with registered and rejected client certificates.

#[cfg(unix)]
#[path = "support/test_database.rs"]
mod test_database;

#[cfg(unix)]
#[path = "t7_tls_client_acceptance/support.rs"]
mod fixture_support;

#[cfg(unix)]
#[path = "t7_tls_client_acceptance/process.rs"]
mod process;

#[cfg(unix)]
use anyhow::{ensure, Context, Result};
#[cfg(unix)]
use chrono::{Duration as ChronoDuration, Utc};
#[cfg(unix)]
use fixture_support::{path_arg, run_openssl, CertificateAuthority, TestDirectory};
#[cfg(unix)]
use keylo::{
    db,
    models::{
        CreateApplicationRequest, CreateMachineCertificateApplicationConstraintParams,
        CreateMachineCertificateBindingParams,
    },
    routes::machine_workload::{MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE},
};
#[cfg(unix)]
use process::{reserve_ports, start_keylo, wait_for_tcp_listener, KeyloChild};
#[cfg(unix)]
use reqwest::{Certificate, Client, Identity, StatusCode};
#[cfg(unix)]
use rustls::pki_types::pem::PemObject;
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use sqlx::PgPool;
#[cfg(unix)]
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
#[cfg(unix)]
use tokio::time::sleep;
#[cfg(unix)]
use uuid::Uuid;

#[cfg(unix)]
const PROCESS_TIMEOUT: Duration = Duration::from_secs(90);

#[cfg(unix)]
struct ClientPrograms {
    go_binary: PathBuf,
    java_classes: PathBuf,
}

#[cfg(unix)]
impl ClientPrograms {
    fn build(directory: &TestDirectory) -> Result<Self> {
        let fixture_root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/t7_tls_client_acceptance");
        let go_binary = directory.path.join("go-probe");
        let go_status = Command::new("go")
            .env("GOTOOLCHAIN", "go1.27.5")
            .args(["build", "-trimpath", "-o"])
            .arg(&go_binary)
            .arg(fixture_root.join("go_probe.go"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("Go 1.27.5 is required for the TLS acceptance")?;
        ensure!(go_status.success(), "Go TLS probe build failed");

        let java_classes = directory.path.join("java-classes");
        fs::create_dir(&java_classes).context("create Java test class directory")?;
        let java_status = Command::new("javac")
            .args(["-encoding", "UTF-8", "-d"])
            .arg(&java_classes)
            .arg(fixture_root.join("TlsProbe.java"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("Java 25 compiler is required for the TLS acceptance")?;
        ensure!(java_status.success(), "Java TLS probe build failed");
        Ok(Self {
            go_binary,
            java_classes,
        })
    }
}

#[cfg(unix)]
async fn wait_ready(child: &mut KeyloChild, port: u16, ca: &Path) -> Result<()> {
    let client = build_rust_client(ca, None)?;
    let url = format!("https://localhost:{port}/readyz");
    let deadline = Instant::now() + PROCESS_TIMEOUT;
    while Instant::now() < deadline {
        if child
            .0
            .as_mut()
            .context("Keylo process guard is empty")?
            .try_wait()
            .context("check Keylo readiness process")?
            .is_some()
        {
            anyhow::bail!("Keylo process exited before readiness");
        }
        if let Ok(response) = client.get(&url).send().await {
            if response.status() == StatusCode::OK {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(200)).await;
    }
    anyhow::bail!("Keylo did not become ready on its native TLS listener")
}

#[cfg(unix)]
async fn seed_machine_probe(pool: &PgPool, client_certificate: &Path) -> Result<(String, String)> {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = db::create_organization(
        pool,
        &format!("t7-tls-{suffix}"),
        "T7 TLS test organization",
        "customer",
    )
    .await?;
    let user = db::create_user(
        pool,
        &format!("t7-tls-owner-{suffix}"),
        &format!("t7-tls-owner-{suffix}@example.test"),
        None,
    )
    .await?;
    let owner = db::get_principal_by_ref(pool, "user", &user.id)
        .await?
        .context("read test organization owner")?;
    db::upsert_organization_membership(
        pool,
        &organization.id,
        &owner.id,
        "active",
        None,
        Some("owner"),
    )
    .await?;
    let application = db::create_application_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        &CreateApplicationRequest {
            slug: format!("t7-tls-{suffix}"),
            name: "T7 TLS test application".to_owned(),
            description: None,
            kind: "api".to_owned(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await?;
    let device = db::create_device_as_organization_manager(
        pool,
        &organization.id,
        &owner.id,
        db::CreateDeviceParams {
            device_id: &format!("t7-tls-device-{suffix}"),
            display_name: "T7 TLS test device",
            organization_id: Some(&organization.id),
        },
    )
    .await?;
    let certificate_der = rustls::pki_types::CertificateDer::from_pem_file(client_certificate)
        .context("read registered client certificate")?;
    let fingerprint = hex::encode(Sha256::digest(certificate_der.as_ref()));
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: Some(&organization.id),
            trust_domain: "example.test",
            workload_path: "/workload/t7-tls",
            uri_san: "spiffe://example.test/workload/t7-tls",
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
            application_id: &application.id,
            organization_id: &organization.id,
            allowed_scopes: &[MACHINE_PROBE_SCOPE.to_owned()],
            allowed_audiences: &[MACHINE_PROBE_AUDIENCE.to_owned()],
        },
    )
    .await?;
    Ok((organization.id, application.id))
}

#[cfg(unix)]
fn build_rust_client(ca_path: &Path, identity: Option<(&Path, &Path)>) -> Result<Client> {
    let root = Certificate::from_pem(&fs::read(ca_path).context("read explicit test root")?)
        .context("parse explicit test root")?;
    let mut builder = Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .add_root_certificate(root);
    if let Some((certificate, private_key)) = identity {
        let mut identity_pem = fs::read(certificate).context("read test client certificate")?;
        identity_pem.extend_from_slice(&fs::read(private_key).context("read test client key")?);
        builder = builder
            .identity(Identity::from_pem(&identity_pem).context("parse test client identity")?);
    }
    builder.build().context("build strict Rust TLS client")
}

#[cfg(unix)]
async fn rust_probe(
    url: &str,
    ca: &Path,
    identity: Option<(&Path, &Path)>,
) -> Result<&'static str> {
    let response = build_rust_client(ca, identity)?.get(url).send().await;
    Ok(match response {
        Ok(response) if response.status() == StatusCode::OK => "HTTP_200",
        Ok(_) => "HTTP_REJECTED",
        Err(_) => "TLS_REJECTED",
    })
}

#[cfg(unix)]
fn external_probe(
    command: &mut Command,
    url: &str,
    ca: &Path,
    identity: Option<(&Path, &Path)>,
) -> Result<String> {
    let (certificate, private_key) = match identity {
        Some((certificate, private_key)) => (path_arg(certificate)?, path_arg(private_key)?),
        None => ("-", "-"),
    };
    let output = command
        .args([url, path_arg(ca)?, certificate, private_key])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .context("run external TLS probe")?;
    ensure!(output.status.success(), "external TLS probe process failed");
    let category = String::from_utf8(output.stdout)
        .context("TLS probe output is not UTF-8")?
        .trim()
        .to_owned();
    Ok(category)
}

#[cfg(unix)]
async fn assert_all_clients(
    programs: &ClientPrograms,
    url: &str,
    ca: &Path,
    identity: Option<(&Path, &Path)>,
    expected: &str,
    case: &str,
) -> Result<()> {
    let rust = rust_probe(url, ca, identity).await?;
    ensure!(
        rust == expected,
        "Rust client {case} returned an unexpected TLS result"
    );
    let go = external_probe(&mut Command::new(&programs.go_binary), url, ca, identity)?;
    ensure!(
        go == expected,
        "Go client {case} returned an unexpected TLS result"
    );
    let java = external_probe(
        Command::new("java").args(["-cp", path_arg(&programs.java_classes)?, "TlsProbe"]),
        url,
        ca,
        identity,
    )?;
    ensure!(
        java == expected,
        "Java client {case} returned an unexpected TLS result"
    );
    Ok(())
}

#[cfg(unix)]
struct ClientIdentity {
    certificate: PathBuf,
    private_key: PathBuf,
}

#[cfg(unix)]
struct AcceptanceMaterials {
    trusted_ca: CertificateAuthority,
    untrusted_ca: CertificateAuthority,
    server_certificate: PathBuf,
    server_key: PathBuf,
    wrong_name_certificate: PathBuf,
    wrong_name_key: PathBuf,
    client: ClientIdentity,
    untrusted_client: ClientIdentity,
}

#[cfg(unix)]
fn create_acceptance_materials(fixture: &TestDirectory) -> Result<AcceptanceMaterials> {
    let trusted_ca = fixture.create_ca("trusted")?;
    let untrusted_ca = fixture.create_ca("untrusted")?;
    let (server_certificate, server_key) = fixture.create_leaf(
        "server-localhost",
        &trusted_ca,
        "serverAuth",
        "DNS:localhost",
    )?;
    let (wrong_name_certificate, wrong_name_key) = fixture.create_leaf(
        "server-wrong-name",
        &trusted_ca,
        "serverAuth",
        "DNS:wrong.example.test",
    )?;
    let (client_certificate, client_key) = fixture.create_leaf(
        "client-registered",
        &trusted_ca,
        "clientAuth",
        "URI:spiffe://example.test/workload/t7-tls",
    )?;
    let (untrusted_client_certificate, untrusted_client_key) = fixture.create_leaf(
        "client-untrusted",
        &untrusted_ca,
        "clientAuth",
        "URI:spiffe://example.test/workload/t7-tls",
    )?;
    let jwt_private = fixture.path.join("jwt-private.pem");
    let jwt_public = fixture.path.join("jwt-public.pem");
    run_openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        path_arg(&jwt_private)?,
    ])?;
    run_openssl(&[
        "pkey",
        "-in",
        path_arg(&jwt_private)?,
        "-pubout",
        "-out",
        path_arg(&jwt_public)?,
    ])?;
    Ok(AcceptanceMaterials {
        trusted_ca,
        untrusted_ca,
        server_certificate,
        server_key,
        wrong_name_certificate,
        wrong_name_key,
        client: ClientIdentity {
            certificate: client_certificate,
            private_key: client_key,
        },
        untrusted_client: ClientIdentity {
            certificate: untrusted_client_certificate,
            private_key: untrusted_client_key,
        },
    })
}

#[cfg(unix)]
async fn exercise_native_tls(
    programs: &ClientPrograms,
    port: u16,
    materials: &AcceptanceMaterials,
) -> Result<()> {
    let url = format!("https://localhost:{port}/readyz");
    assert_all_clients(
        programs,
        &url,
        &materials.trusted_ca.certificate,
        None,
        "HTTP_200",
        "trusted native HTTPS",
    )
    .await?;
    assert_all_clients(
        programs,
        &url,
        &materials.untrusted_ca.certificate,
        None,
        "TLS_REJECTED",
        "untrusted native HTTPS root",
    )
    .await
}

#[cfg(unix)]
async fn exercise_machine_mtls(
    programs: &ClientPrograms,
    port: u16,
    organization_id: &str,
    application_id: &str,
    materials: &AcceptanceMaterials,
) -> Result<()> {
    let url = format!(
        "https://localhost:{port}/v1/machine/organizations/{organization_id}/applications/{application_id}/probe"
    );
    assert_all_clients(
        programs,
        &url,
        &materials.trusted_ca.certificate,
        Some((&materials.client.certificate, &materials.client.private_key)),
        "HTTP_200",
        "registered machine mTLS certificate",
    )
    .await?;
    assert_all_clients(
        programs,
        &url,
        &materials.trusted_ca.certificate,
        None,
        "TLS_REJECTED",
        "missing machine mTLS certificate",
    )
    .await?;
    assert_all_clients(
        programs,
        &url,
        &materials.trusted_ca.certificate,
        Some((
            &materials.untrusted_client.certificate,
            &materials.untrusted_client.private_key,
        )),
        "TLS_REJECTED",
        "untrusted machine mTLS certificate",
    )
    .await
}

#[cfg(unix)]
async fn exercise_wrong_server_name(
    database_url: &str,
    fixture: &TestDirectory,
    programs: &ClientPrograms,
    materials: &AcceptanceMaterials,
) -> Result<()> {
    let ports = reserve_ports()?;
    let mut keylo = start_keylo(
        database_url,
        fixture,
        &materials.wrong_name_certificate,
        &materials.wrong_name_key,
        &materials.trusted_ca.certificate,
        &ports,
    )?;
    wait_for_tcp_listener(&mut keylo, ports.public).await?;
    let url = format!("https://localhost:{}/readyz", ports.public);
    assert_all_clients(
        programs,
        &url,
        &materials.trusted_ca.certificate,
        None,
        "TLS_REJECTED",
        "native HTTPS hostname mismatch",
    )
    .await?;
    keylo.stop()
}

#[cfg(unix)]
async fn run_acceptance(database_url: &str, pool: &PgPool) -> Result<()> {
    let fixture = TestDirectory::new()?;
    let materials = create_acceptance_materials(&fixture)?;
    let programs = ClientPrograms::build(&fixture)?;
    db::run_migrations(pool)
        .await
        .context("migrate isolated PostgreSQL database")?;
    let (organization_id, application_id) =
        seed_machine_probe(pool, &materials.client.certificate).await?;

    let ports = reserve_ports()?;
    let mut keylo = start_keylo(
        database_url,
        &fixture,
        &materials.server_certificate,
        &materials.server_key,
        &materials.trusted_ca.certificate,
        &ports,
    )?;
    wait_ready(&mut keylo, ports.public, &materials.trusted_ca.certificate).await?;
    exercise_native_tls(&programs, ports.public, &materials).await?;
    exercise_machine_mtls(
        &programs,
        ports.machine,
        &organization_id,
        &application_id,
        &materials,
    )
    .await?;
    keylo.stop()?;
    exercise_wrong_server_name(database_url, &fixture, &programs, &materials).await
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires PostgreSQL 17, OpenSSL, Go 1.27.5, Rust 1.100.1, and Java 25"]
async fn t7_clients_verify_real_keylo_native_tls_and_machine_mtls() -> Result<()> {
    let prefix = "keylo_t7_tls";
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database(prefix).await?;
    let result =
        tokio::time::timeout(PROCESS_TIMEOUT * 3, run_acceptance(&database_url, &pool)).await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result.context("T7 TLS client acceptance exceeded its deadline")??;
    cleanup.context("remove isolated T7 TLS acceptance database")?;
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn t7_clients_verify_real_keylo_native_tls_and_machine_mtls() {
    eprintln!("This local acceptance currently requires a Unix loopback host.");
}
