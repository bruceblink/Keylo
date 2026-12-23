#![cfg(unix)]

//! PostgreSQL, trust-runtime, and machine-listener integration acceptance.
//!
//! The test proves that an explicitly selected active database bundle can be
//! published and applied to a machine listener. It does not start a watcher or
//! distribute state between processes.

use axum::serve::Listener;
use chrono::{Duration, Utc};
use keylo::{
    db::{
        activate_trust_bundle_version, create_trust_bundle_version, init_db_pool, run_migrations,
    },
    machine_mtls_listener::MachineMtlsListener,
    models::CreateTrustBundleVersionParams,
    mtls_trust_bundle_database::publish_active_trust_bundle,
    mtls_trust_bundle_listener_apply::apply_trust_bundle_snapshot_to_listener,
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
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
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration as StdDuration,
};
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use uuid::Uuid;

const MIGRATION: &str = include_str!("../migrations/20261225130000_add_trust_bundle_versions.sql");

struct Fixture {
    directory: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-trust-e2e-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("fixture directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("fixture directory must be private");
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn ca(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path(&format!("{name}.ca.crt.pem"));
        let key = self.path(&format!("{name}.ca.key.pem"));
        run_openssl(vec![
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "4",
            "-subj",
            &format!("/CN=Keylo Trust E2E {name}"),
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            &path_arg(&key),
            "-out",
            &path_arg(&certificate),
        ]);
        (certificate, key)
    }

    fn leaf(
        &self,
        name: &str,
        ca: &Path,
        ca_key: &Path,
        extended_key_usage: &str,
        subject_alt_name: &str,
    ) -> (PathBuf, PathBuf) {
        let certificate = self.path(&format!("{name}.crt.pem"));
        let key = self.path(&format!("{name}.key.pem"));
        let csr = self.path(&format!("{name}.csr.pem"));
        let extensions = self.path(&format!("{name}.ext"));
        fs::write(
            &extensions,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=critical,{extended_key_usage}\nsubjectAltName={subject_alt_name}\n"
            ),
        )
            .expect("leaf extensions must be written");
        run_openssl(vec![
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            &path_arg(&key),
            "-out",
            &path_arg(&csr),
        ]);
        run_openssl(vec![
            "x509",
            "-req",
            "-in",
            &path_arg(&csr),
            "-CA",
            &path_arg(ca),
            "-CAkey",
            &path_arg(ca_key),
            "-CAcreateserial",
            "-days",
            "2",
            "-sha256",
            "-extfile",
            &path_arg(&extensions),
            "-out",
            &path_arg(&certificate),
        ]);
        (certificate, key)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&url).await.expect("connect PostgreSQL 17");
    run_migrations(&pool).await.expect("apply migrations");
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("trust bundle migration must be rerunnable");
    pool
}

async fn active_bundle(pool: &PgPool, domain: &str, version: i64, pem: &[u8]) {
    let row = create_trust_bundle_version(
        pool,
        CreateTrustBundleVersionParams {
            organization_id: None,
            trust_domain: domain,
            version,
            bundle_sha256: &digest(pem),
            certificate_count: 1,
            not_before: (Utc::now() - Duration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + Duration::hours(2)).naive_utc(),
        },
    )
    .await
    .expect("bundle metadata must be created");
    activate_trust_bundle_version(pool, &row.id)
        .await
        .expect("bundle must activate")
        .expect("bundle must remain available");
}

fn digest(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}
fn path(value: &Path) -> &str {
    value.to_str().expect("fixture path must be UTF-8")
}
fn path_arg(value: &Path) -> String {
    path(value).to_owned()
}

fn run_openssl(arguments: Vec<&str>) {
    let status = std::process::Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required");
    assert!(status.success(), "OpenSSL command failed");
}

fn client_config(
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&fs::read(server_ca).expect("read server CA"))
        .collect::<Result<Vec<_>, _>>()
        .expect("decode server CA")
    {
        roots.add(certificate).expect("add server CA");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots);
    Arc::new(
        builder
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(
                    &fs::read(client_certificate).expect("read client certificate"),
                )
                .collect::<Result<Vec<_>, _>>()
                .expect("decode client certificate"),
                PrivateKeyDer::from_pem_slice(&fs::read(client_key).expect("read client key"))
                    .expect("decode client key"),
            )
            .expect("client config"),
    )
}

async fn connect(
    address: SocketAddr,
    server_ca: &Path,
    certificate: &Path,
    key: &Path,
) -> Result<TlsStream<TcpStream>, String> {
    let connector = TlsConnector::from(client_config(server_ca, certificate, key));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    connector
        .connect(
            ServerName::try_from(String::from("localhost")).map_err(|error| error.to_string())?,
            stream,
        )
        .await
        .map_err(|error| error.to_string())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn database_bundle_publish_applies_to_machine_listener() -> anyhow::Result<()> {
    let pool = pool().await;
    let fixture = Fixture::new();
    let (server_ca, server_ca_key) = fixture.ca("server");
    let (server_certificate, server_key) = fixture.leaf(
        "server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_ca_a, client_ca_a_key) = fixture.ca("client-a");
    let (client_a_certificate, client_a_key) = fixture.leaf(
        "client-a",
        &client_ca_a,
        &client_ca_a_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/db-a",
    );
    let (client_ca_b, client_ca_b_key) = fixture.ca("client-b");
    let (client_b_certificate, client_b_key) = fixture.leaf(
        "client-b",
        &client_ca_b,
        &client_ca_b_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/db-b",
    );
    let domain = format!("trust-db-listener-{}.test", Uuid::new_v4().simple());
    active_bundle(&pool, &domain, 1, &fs::read(&client_ca_a)?).await;
    let runtime = MachineTrustBundleRuntime::new();
    publish_active_trust_bundle(&pool, &runtime, None, &domain, 1, &fs::read(&client_ca_a)?)
        .await?;
    let snapshot = runtime.snapshot()?.expect("snapshot must exist");
    let config = keylo::mtls_trust_bundle_server::build_machine_server_config_from_snapshot(
        &server_certificate,
        &server_key,
        &snapshot,
    )?;
    let listener = MachineMtlsListener::bind("127.0.0.1:0".parse()?, config).await?;
    let address = listener.local_addr()?;
    let mut listener = listener;
    apply_trust_bundle_snapshot_to_listener(&runtime, &server_certificate, &server_key, &listener)?;
    let client_a_task = tokio::spawn({
        let ca = server_ca.clone();
        let cert = client_a_certificate.clone();
        let key = client_a_key.clone();
        async move { connect(address, &ca, &cert, &key).await }
    });
    let (_server_a, _) = timeout(StdDuration::from_secs(2), listener.accept()).await?;
    client_a_task.await?.map_err(anyhow::Error::msg)?;
    active_bundle(&pool, &domain, 2, &fs::read(&client_ca_b)?).await;
    publish_active_trust_bundle(&pool, &runtime, None, &domain, 2, &fs::read(&client_ca_b)?)
        .await?;
    apply_trust_bundle_snapshot_to_listener(&runtime, &server_certificate, &server_key, &listener)?;
    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _old_client = connect(address, &server_ca, &client_a_certificate, &client_a_key).await;
    sleep(StdDuration::from_millis(100)).await;
    assert!(
        !accept_task.is_finished(),
        "old client must not be returned after bundle replacement"
    );
    let client_b = connect(address, &server_ca, &client_b_certificate, &client_b_key)
        .await
        .expect("client B must connect");
    let (_server_b, remote_b) = timeout(StdDuration::from_secs(2), accept_task).await??;
    assert_eq!(
        remote_b
            .connection_info()
            .expect("connection info")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/db-b"
    );
    drop(client_b);
    Ok(())
}
