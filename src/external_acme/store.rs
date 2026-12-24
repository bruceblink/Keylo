//! Durable, owner-only account and order state for one external ACME client.

use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use uuid::Uuid;

pub(super) fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .context("cannot open ACME input file")?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "invalid ACME input file size or type"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "ACME input file exceeds size limit"
    );
    Ok(bytes)
}

/// The descriptor holds the advisory lock until the command exits.
pub(super) fn lock(directory: &Path) -> Result<File> {
    let meta = fs::symlink_metadata(directory).context("ACME state directory must exist")?;
    let uid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0,
        "ACME state directory must be owned by the process user with mode 0700"
    );
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join("client.lock"))?;
    check_secret_file(&file)?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    ensure!(result == 0, "another external ACME command is active");
    Ok(file)
}

fn check_secret_file(file: &File) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1,
        "ACME state file must be a private regular file owned by the process user"
    );
    Ok(())
}

pub(super) fn read_secret(directory: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join(name))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    check_secret_file(&file)?;
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 1024 * 1024,
        "ACME state file exceeds size limit"
    );
    Ok(Some(bytes))
}

pub(super) fn remove_secret(directory: &Path, name: &str) -> Result<()> {
    // Recheck the file before removing it from the protected directory.
    ensure!(
        read_secret(directory, name)?.is_some(),
        "ACME secret file is missing"
    );
    fs::remove_file(directory.join(name))?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub(super) fn read_state<T: DeserializeOwned>(directory: &Path) -> Result<Option<T>> {
    read_secret(directory, "order.json")?
        .map(|bytes| serde_json::from_slice(&bytes).context("invalid saved ACME order state"))
        .transpose()
}

pub(super) fn save_state<T: Serialize>(directory: &Path, value: &T) -> Result<()> {
    write_atomic(
        &directory.join("order.json"),
        &serde_json::to_vec(value)?,
        0o600,
    )
}

/// Publish a complete HTTP-01 response without replacing any existing file.
/// A crash before the link leaves no partial response at the token path.
pub(super) fn publish_challenge(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_challenge_with_link(path, bytes, |source, target| fs::hard_link(source, target))
}

fn publish_challenge_with_link(
    path: &Path,
    bytes: &[u8],
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .context("HTTP-01 token has no parent directory")?;
    let temporary = parent.join(format!(".keylo-acme-{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        file.set_permissions(Permissions::from_mode(0o644))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        match link(&temporary, path) {
            Ok(()) => File::open(parent)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                ensure!(
                    read_bounded(path, 1024)? == bytes,
                    "HTTP-01 token file already exists with different content"
                );
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    })();
    let cleanup = fs::remove_file(&temporary);
    result?;
    cleanup?;
    Ok(())
}

/// Write a new file then rename and sync the directory. The caller chooses
/// whether its contents are secret or public.
pub(super) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .context("ACME output has no parent directory")?;
    let temporary: PathBuf = parent.join(format!(".keylo-acme-{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        file.set_permissions(Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_publication_is_complete_and_never_overwrites_a_conflict() {
        let dir = std::env::temp_dir().join(format!("keylo-acme-store-test-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let token = dir.join("token");
        publish_challenge(&token, b"complete-response").unwrap();
        publish_challenge(&token, b"complete-response").unwrap();
        assert!(publish_challenge(&token, b"different-response").is_err());
        assert_eq!(fs::read(&token).unwrap(), b"complete-response");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsupported_hard_links_preserve_existing_files_and_remove_temporary_output() {
        let dir = std::env::temp_dir().join(format!("keylo-acme-store-test-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let token = dir.join("token");
        let certificate = dir.join("chain.pem");
        fs::write(&token, b"existing-response").unwrap();
        fs::write(&certificate, b"existing-certificate").unwrap();
        let result = publish_challenge_with_link(&token, b"new-response", |_, _| {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&token).unwrap(), b"existing-response");
        assert_eq!(fs::read(&certificate).unwrap(), b"existing-certificate");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
