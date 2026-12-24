//! Exercise the opt-in watcher through the real Keylo process.

use super::*;

fn write_bundle(directory: &Path, version: u64, bundle: &[u8], digest: &str) -> (PathBuf, PathBuf) {
    let bundle_path = directory.join("watched-bundle.pem");
    let manifest_path = directory.join("watched-bundle.json");
    fs::write(&bundle_path, bundle).expect("write trust bundle");
    fs::write(
        &manifest_path,
        serde_json::to_vec(&serde_json::json!({
            "version": version,
            "scope": "machine",
            "trust_domain": "example.test",
            "bundle_sha256": digest,
            "certificate_count": if bundle.windows(27).filter(|part| *part == b"-----BEGIN CERTIFICATE-----").count() == 2 { 2 } else { 1 },
        }))
        .expect("encode trust manifest"),
    )
    .expect("write trust manifest");
    (bundle_path, manifest_path)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn start_watched_process(
    database_url: &str,
    server_port: u16,
    machine_port: u16,
    certificate: &Path,
    key: &Path,
    bundle: &Path,
    manifest: &Path,
) -> ChildGuard {
    let current_dir = std::env::current_dir().expect("test working directory");
    let fixture_dir = certificate.parent().expect("certificate fixture directory");
    ChildGuard(Some(
        Command::new(env!("CARGO_BIN_EXE_keylo"))
            .current_dir(&current_dir)
            .env("DATABASE_URL", database_url)
            .env("RUN_DATABASE_MIGRATIONS", "true")
            .env("ENVIRONMENT", "test")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", server_port.to_string())
            .env(
                "OIDC_PUBLIC_ISSUER",
                format!("http://127.0.0.1:{server_port}"),
            )
            .env("ALLOW_INSECURE_INTERNAL_HTTP", "true")
            .env("OAUTH_STATE_BACKEND", "postgres")
            .env("SECURITY_STATE_BACKEND", "postgres")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("MFA_SECRET_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .env("JWT_PRIVATE_KEY_PATH", fixture_dir.join("jwt-private.pem"))
            .env("JWT_PUBLIC_KEY_PATH", fixture_dir.join("jwt-public.pem"))
            .env("MTLS_ENABLED", "true")
            .env("MTLS_CERT_PATH", certificate)
            .env("MTLS_KEY_PATH", key)
            .env_remove("MTLS_CLIENT_CA_PATH")
            .env("MTLS_ADDR", "127.0.0.1")
            .env("MTLS_PORT", machine_port.to_string())
            .env("KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED", "true")
            .env("KEYLO_MACHINE_TRUST_BUNDLE_PATH", bundle)
            .env("KEYLO_MACHINE_TRUST_BUNDLE_MANIFEST_PATH", manifest)
            .env("KEYLO_MACHINE_TRUST_BUNDLE_POLL_SECONDS", "1")
            .env("LOG_TO_FILE", "false")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start watched Keylo process"),
    ))
}

async fn wait_for_client(
    address: SocketAddr,
    server_ca: &Path,
    client: (&Path, &Path),
    route: (&str, &str),
    accepted: bool,
) {
    for _ in 0..60 {
        let result = machine_request(
            address,
            server_ca,
            Some(client.0),
            Some(client.1),
            route.0,
            route.1,
        )
        .await;
        if (accepted
            && result
                .as_ref()
                .is_ok_and(|response| response.starts_with("HTTP/1.1 200")))
            || (!accepted && result.is_err())
        {
            return;
        }
        sleep(Duration::from_millis(250)).await;
    }
    panic!("machine TLS did not reach expected acceptance={accepted}");
}

async fn assert_startup_rejected(mut process: ChildGuard) {
    let child = process.0.as_mut().expect("Keylo process exists");
    for _ in 0..80 {
        if let Some(status) = child.try_wait().expect("check Keylo startup") {
            assert!(!status.success(), "invalid initial manifest was accepted");
            process.0 = None;
            return;
        }
        sleep(Duration::from_millis(250)).await;
    }
    panic!("Keylo accepted an invalid initial manifest");
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17, OpenSSL and the built Keylo binary"]
async fn opt_in_file_bundle_rotates_the_real_machine_listener() {
    let database_url = database_fixture_url();
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect database");
    db::run_migrations(&pool).await.expect("migrate database");
    let old = CertificateFixture::new();
    let new = CertificateFixture::new();
    old.jwt_keys();
    let (old_ca, old_ca_key) = old.ca();
    let (new_ca, new_ca_key) = new.ca();
    let run = Uuid::new_v4().simple().to_string();
    let old_workload = format!("/workload/old-{run}");
    let new_workload = format!("/workload/new-{run}");
    let (server, server_key) = old.leaf(
        "server",
        &old_ca,
        &old_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let old_client = old.leaf(
        "old",
        &old_ca,
        &old_ca_key,
        "clientAuth",
        &format!("URI:spiffe://example.test{old_workload}"),
    );
    let new_client = new.leaf(
        "new",
        &new_ca,
        &new_ca_key,
        "clientAuth",
        &format!("URI:spiffe://example.test{new_workload}"),
    );
    let old_route = seed_fixture(&pool, &old_client.0, &old_workload).await;
    let new_route = seed_fixture(&pool, &new_client.0, &new_workload).await;
    let old_pem = fs::read(&old_ca).expect("read old root");
    let new_pem = fs::read(&new_ca).expect("read new root");
    let (bundle, manifest) = write_bundle(&old.path, 1, &old_pem, &digest(&old_pem));
    let public_port = reserve_port();
    let machine_port = reserve_port();
    write_bundle(&old.path, 1, &old_pem, &"0".repeat(64));
    assert_startup_rejected(start_watched_process(
        &database_url,
        public_port,
        machine_port,
        &server,
        &server_key,
        &bundle,
        &manifest,
    ))
    .await;
    write_bundle(&old.path, 1, &old_pem, &digest(&old_pem));
    let mut process = start_watched_process(
        &database_url,
        public_port,
        machine_port,
        &server,
        &server_key,
        &bundle,
        &manifest,
    );
    wait_ready(public_port).await;
    let address = SocketAddr::from(([127, 0, 0, 1], machine_port));
    let old_identity = (old_client.0.as_path(), old_client.1.as_path());
    let new_identity = (new_client.0.as_path(), new_client.1.as_path());
    let old_target = (old_route.0.as_str(), old_route.1.as_str());
    let new_target = (new_route.0.as_str(), new_route.1.as_str());
    wait_for_client(address, &old_ca, old_identity, old_target, true).await;
    wait_for_client(address, &old_ca, new_identity, new_target, false).await;

    // A corrupt candidate must leave the last working listener configuration.
    write_bundle(&old.path, 2, &new_pem, &digest(&old_pem));
    sleep(Duration::from_millis(1500)).await;
    wait_for_client(address, &old_ca, old_identity, old_target, true).await;
    wait_for_client(address, &old_ca, new_identity, new_target, false).await;

    let overlap = [old_pem.as_slice(), new_pem.as_slice()].concat();
    write_bundle(&old.path, 2, &overlap, &digest(&overlap));
    wait_for_client(address, &old_ca, new_identity, new_target, true).await;
    wait_for_client(address, &old_ca, old_identity, old_target, true).await;
    write_bundle(&old.path, 3, &new_pem, &digest(&new_pem));
    wait_for_client(address, &old_ca, new_identity, new_target, true).await;
    wait_for_client(address, &old_ca, old_identity, old_target, false).await;

    let child = process.0.as_mut().expect("Keylo process exists");
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    for _ in 0..80 {
        if let Some(status) = child.try_wait().expect("check Keylo shutdown") {
            assert!(status.success(), "Keylo shutdown failed");
            process.0 = None;
            pool.close().await;
            return;
        }
        sleep(Duration::from_millis(250)).await;
    }
    panic!("Keylo did not shut down its watcher");
}
