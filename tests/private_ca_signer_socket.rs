#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use keylo::private_ca_signer_ipc::{bind_private_socket, SignerIpcError};
use tokio::net::UnixListener;

static PATH_COUNTER: AtomicU64 = AtomicU64::new(0);

fn path(label: &str) -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    let counter = PATH_COUNTER.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!(
        "/tmp/keylo-signer-socket-{label}-{}-{timestamp}-{counter}",
        std::process::id()
    ))
}

#[tokio::test]
async fn private_binding_sets_owner_only_socket_mode() {
    let socket_path = path("permissions");
    let listener = bind_private_socket(&socket_path).expect("private socket must bind");
    let metadata = fs::symlink_metadata(&socket_path).expect("socket metadata must be readable");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    drop(listener);
    fs::remove_file(socket_path).expect("socket must be removable after listener closes");
}

#[test]
fn private_binding_does_not_remove_regular_file_placeholder() {
    let socket_path = path("regular");
    fs::write(&socket_path, b"keep this file").expect("placeholder must be created");

    let error = bind_private_socket(&socket_path).expect_err("regular file must fail closed");
    assert!(matches!(error, SignerIpcError::SocketPathOccupied));
    assert_eq!(
        fs::read(&socket_path).expect("placeholder must remain"),
        b"keep this file"
    );
    fs::remove_file(socket_path).expect("placeholder must be removable");
}

#[test]
fn private_binding_does_not_remove_directory_placeholder() {
    let socket_path = path("directory");
    fs::create_dir(&socket_path).expect("directory placeholder must be created");

    let error = bind_private_socket(&socket_path).expect_err("directory must fail closed");
    assert!(matches!(error, SignerIpcError::SocketPathOccupied));
    assert!(socket_path.is_dir(), "directory placeholder must remain");
    fs::remove_dir(socket_path).expect("directory placeholder must be removable");
}

#[tokio::test]
async fn private_binding_replaces_owned_stale_socket() {
    let socket_path = path("stale");
    let stale_listener = UnixListener::bind(&socket_path).expect("stale socket must bind");
    drop(stale_listener);
    let stale_metadata = fs::symlink_metadata(&socket_path).expect("stale socket must remain");
    assert!(stale_metadata.file_type().is_socket());

    let listener = bind_private_socket(&socket_path).expect("owned stale socket must replace");
    let metadata = fs::symlink_metadata(&socket_path).expect("replacement socket must exist");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    drop(listener);
    fs::remove_file(socket_path).expect("replacement socket must be removable");
}
