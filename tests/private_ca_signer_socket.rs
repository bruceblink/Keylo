#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{symlink, FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use keylo::private_ca_signer_ipc::{bind_private_socket, SignerIpcError};
use tokio::net::UnixListener;

static PATH_COUNTER: AtomicU64 = AtomicU64::new(0);

fn private_socket_path(label: &str) -> (PathBuf, PathBuf) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after epoch")
        .as_nanos();
    let counter = PATH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = PathBuf::from(format!(
        "/tmp/keylo-signer-socket-dir-{label}-{}-{timestamp}-{counter}",
        std::process::id()
    ));
    fs::create_dir(&directory).expect("private socket directory must be created");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("private socket directory must be owner-only");
    (directory.join("signer.sock"), directory)
}

fn public_socket_path(label: &str, mode: u32) -> (PathBuf, PathBuf) {
    let (socket_path, directory) = private_socket_path(label);
    fs::set_permissions(&directory, fs::Permissions::from_mode(mode))
        .expect("public socket directory mode must be set");
    (socket_path, directory)
}

fn remove_socket_directory(socket_path: &PathBuf, directory: &PathBuf) {
    if socket_path.exists() {
        fs::remove_file(socket_path).expect("socket placeholder must be removable");
    }
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .expect("private directory mode must be restorable");
    fs::remove_dir(directory).expect("private socket directory must be removable");
}

#[tokio::test]
async fn private_binding_sets_owner_only_socket_mode() {
    let (socket_path, directory) = private_socket_path("permissions");
    let listener = bind_private_socket(&socket_path).expect("private socket must bind");
    let metadata = fs::symlink_metadata(&socket_path).expect("socket metadata must be readable");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    drop(listener);
    remove_socket_directory(&socket_path, &directory);
}

#[test]
fn private_binding_does_not_remove_regular_file_placeholder() {
    let (socket_path, directory) = private_socket_path("regular");
    fs::write(&socket_path, b"keep this file").expect("placeholder must be created");

    let error = bind_private_socket(&socket_path).expect_err("regular file must fail closed");
    assert!(matches!(error, SignerIpcError::SocketPathOccupied));
    assert_eq!(
        fs::read(&socket_path).expect("placeholder must remain"),
        b"keep this file"
    );
    remove_socket_directory(&socket_path, &directory);
}

#[test]
fn private_binding_does_not_remove_directory_placeholder() {
    let (socket_path, directory) = private_socket_path("directory");
    fs::create_dir(&socket_path).expect("directory placeholder must be created");

    let error = bind_private_socket(&socket_path).expect_err("directory must fail closed");
    assert!(matches!(error, SignerIpcError::SocketPathOccupied));
    assert!(socket_path.is_dir(), "directory placeholder must remain");
    fs::remove_dir(&socket_path).expect("directory placeholder must be removable");
    remove_socket_directory(&socket_path, &directory);
}

#[tokio::test]
async fn private_binding_replaces_owned_stale_socket() {
    let (socket_path, directory) = private_socket_path("stale");
    let stale_listener = UnixListener::bind(&socket_path).expect("stale socket must bind");
    drop(stale_listener);
    let stale_metadata = fs::symlink_metadata(&socket_path).expect("stale socket must remain");
    assert!(stale_metadata.file_type().is_socket());

    let listener = bind_private_socket(&socket_path).expect("owned stale socket must replace");
    let metadata = fs::symlink_metadata(&socket_path).expect("replacement socket must exist");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    drop(listener);
    remove_socket_directory(&socket_path, &directory);
}

#[test]
fn private_binding_does_not_remove_symlink_placeholder() {
    let (socket_path, directory) = private_socket_path("symlink");
    let target = directory.join("target");
    fs::write(&target, b"keep this target").expect("symlink target must be created");
    symlink(&target, &socket_path).expect("placeholder symlink must be created");

    let error = bind_private_socket(&socket_path).expect_err("symlink must fail closed");
    assert!(matches!(error, SignerIpcError::SocketPathOccupied));
    assert!(socket_path.is_symlink(), "symlink placeholder must remain");
    assert_eq!(
        fs::read(&target).expect("symlink target must remain"),
        b"keep this target"
    );
    fs::remove_file(&socket_path).expect("symlink placeholder must be removable");
    fs::remove_file(target).expect("symlink target must be removable");
    fs::remove_dir(directory).expect("private socket directory must be removable");
}

#[test]
fn private_binding_rejects_public_parent_permissions() {
    for (label, mode) in [("parent-750", 0o750), ("parent-755", 0o755)] {
        let (socket_path, directory) = public_socket_path(label, mode);
        let error = bind_private_socket(&socket_path).expect_err("public parent must fail closed");
        assert!(matches!(error, SignerIpcError::SocketParentPermission));
        remove_socket_directory(&socket_path, &directory);
    }
}

#[test]
fn private_binding_rejects_non_directory_parent() {
    let (_, directory) = private_socket_path("parent-file");
    fs::remove_dir(&directory).expect("temporary directory must be removable");
    fs::write(&directory, b"not a directory").expect("parent file must be created");
    let socket_path = directory.join("signer.sock");

    let error = bind_private_socket(&socket_path).expect_err("file parent must fail closed");
    assert!(matches!(error, SignerIpcError::SocketParentNotDirectory));
    fs::remove_file(directory).expect("parent file must be removable");
}
