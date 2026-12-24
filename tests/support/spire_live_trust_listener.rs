//! Feed live SPIRE stream snapshots through the file watcher into a listener.

use super::*;
use axum::serve::Listener;
use keylo::{
    mtls_trust_bundle_file::reload_trust_bundle_file,
    mtls_trust_bundle_file_listener::{
        watch_trust_bundle_file_and_apply_listener_handle, TrustBundleFileListenerConfig,
    },
};
use tokio::sync::watch;

fn stream_material(root: &Path) -> SvidMaterial {
    let current =
        fs::canonicalize(root.join("stream/current")).expect("resolve live stream snapshot");
    SvidMaterial {
        certificate: current.join("svid.pem"),
        key: current.join("svid.key"),
        bundle: current.join("bundle.pem"),
    }
}

fn write_candidate(directory: &Path, version: u64, bundle: &Path, valid: bool) {
    let pem = fs::read(bundle).expect("read live SPIRE bundle");
    let digest = if valid {
        hex::encode(Sha256::digest(&pem))
    } else {
        "0".repeat(64)
    };
    let count = pem
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .filter(|part| *part == b"-----BEGIN CERTIFICATE-----")
        .count();
    fs::write(directory.join("bundle.pem"), &pem).expect("write live bundle");
    fs::write(
        directory.join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "version": version, "scope": "machine", "trust_domain": TRUST_DOMAIN,
            "bundle_sha256": digest, "certificate_count": count,
        }))
        .expect("encode manifest"),
    )
    .expect("write live manifest");
}

async fn phase(root: &Path, name: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    while !root.join(format!("phase-{name}")).exists() {
        assert!(
            !root.join("live-stop").exists(),
            "SPIRE orchestration stopped"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "SPIRE phase {name} timed out"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn acknowledge(root: &Path, name: &str) {
    fs::write(root.join(format!("ack-{name}")), b"ok").expect("acknowledge SPIRE phase");
}

async fn version(runtime: &MachineTrustBundleRuntime, expected: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if runtime
            .snapshot()
            .expect("read runtime")
            .is_some_and(|s| s.metadata.version == expected)
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "bundle version {expected} not applied"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn echo(address: SocketAddr, material: &RotationMaterial, client: &SvidMaterial) {
    let mut stream = timeout(
        CONNECTION_TIMEOUT,
        connect_client(address, material, client),
    )
    .await
    .expect("SVID handshake timed out")
    .expect("SVID handshake rejected");
    stream.write_all(b"x").await.expect("send probe");
    let mut response = [0];
    timeout(CONNECTION_TIMEOUT, stream.read_exact(&mut response))
        .await
        .expect("probe timed out")
        .expect("read probe");
    assert_eq!(&response, b"y");
}

#[tokio::test]
#[ignore = "requires the live SPIRE rotation orchestration"]
async fn live_stream_updates_native_listener() {
    let root = required_path("KEYLO_SPIRE_LIVE_DIR");
    let files = root.join("live-listener");
    fs::create_dir(&files).expect("create live listener directory");
    let initial = stream_material(&root);
    let material = RotationMaterial {
        server_certificate: required_path("KEYLO_SPIRE_ROTATION_SERVER_CERT"),
        server_key: required_path("KEYLO_SPIRE_ROTATION_SERVER_KEY"),
        server_ca: required_path("KEYLO_SPIRE_ROTATION_SERVER_CA"),
        initial: initial.clone(),
        leaf_rotated: initial.clone(),
        final_svid: initial.clone(),
    };
    write_candidate(&files, 1, &initial.bundle, true);
    let runtime = MachineTrustBundleRuntime::new();
    reload_trust_bundle_file(
        &runtime,
        &files.join("bundle.pem"),
        &files.join("manifest.json"),
    )
    .expect("validate initial bundle");
    let snapshot = runtime
        .snapshot()
        .expect("read snapshot")
        .expect("initial snapshot");
    let config = build_server_config(&material, &snapshot);
    let mut listener = MachineMtlsListener::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .expect("bind native listener");
    let address = listener.local_addr().expect("listener address");
    let (stop, shutdown) = watch::channel(false);
    let watcher = tokio::spawn(watch_trust_bundle_file_and_apply_listener_handle(
        runtime.clone(),
        TrustBundleFileListenerConfig {
            bundle_path: files.join("bundle.pem"),
            manifest_path: files.join("manifest.json"),
            server_certificate_path: material.server_certificate.clone(),
            server_private_key_path: material.server_key.clone(),
            poll_interval: Duration::from_millis(50),
        },
        listener.config_handle(),
        shutdown,
    ));
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await;
            tokio::spawn(async move {
                let mut byte = [0];
                if stream.read_exact(&mut byte).await.is_ok() {
                    let _ = stream.write_all(b"y").await;
                }
            });
        }
    });
    echo(address, &material, &initial).await;
    acknowledge(&root, "ready");

    phase(&root, "reconnected").await;
    let reconnected = stream_material(&root);
    assert_ne!(
        first_certificate(&initial.certificate),
        first_certificate(&reconnected.certificate)
    );
    assert_eq!(
        bundle_certificates(&initial.bundle),
        bundle_certificates(&reconnected.bundle)
    );
    echo(address, &material, &reconnected).await;
    acknowledge(&root, "reconnected");

    phase(&root, "prepared").await;
    let prepared = stream_material(&root);
    write_candidate(&files, 2, &prepared.bundle, true);
    version(&runtime, 2).await;
    echo(address, &material, &initial).await;
    acknowledge(&root, "prepared");

    phase(&root, "newroot").await;
    let new_root = stream_material(&root);
    assert_ne!(
        first_certificate(&initial.certificate),
        first_certificate(&new_root.certificate)
    );
    echo(address, &material, &new_root).await;
    acknowledge(&root, "newroot");

    phase(&root, "final").await;
    let final_svid = stream_material(&root);
    write_candidate(&files, 3, &final_svid.bundle, false);
    tokio::time::sleep(Duration::from_millis(250)).await;
    version(&runtime, 2).await;
    echo(address, &material, &initial).await;
    echo(address, &material, &new_root).await;
    write_candidate(&files, 3, &final_svid.bundle, true);
    version(&runtime, 3).await;
    echo(address, &material, &final_svid).await;
    assert_old_svid_rejected(
        timeout(
            CONNECTION_TIMEOUT,
            connect_client(address, &material, &initial),
        )
        .await,
    )
    .await;
    acknowledge(&root, "final");
    stop.send(true).expect("stop watcher");
    watcher
        .await
        .expect("watcher task")
        .expect("watcher shutdown");
    server.abort();
    let _ = server.await;
}
