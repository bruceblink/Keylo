use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use uuid::Uuid;

/// Owns only the directory it creates and its one known socket path.
pub(crate) struct TestSocketDirectory {
    root: PathBuf,
    closed: bool,
}

impl TestSocketDirectory {
    pub(crate) fn new() -> Result<Self> {
        // macOS temporary directories can exceed the Unix socket address limit.
        let root = PathBuf::from("/tmp").join(format!(
            "kcrl-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .context("create private CRL test socket directory")?;
        Ok(Self {
            root,
            closed: false,
        })
    }

    pub(crate) fn socket_path(&self) -> PathBuf {
        self.root.join("signer.sock")
    }

    pub(crate) fn close(mut self) -> Result<()> {
        self.remove_owned_paths()?;
        self.closed = true;
        Ok(())
    }

    fn remove_owned_paths(&self) -> Result<()> {
        remove_socket_if_present(&self.socket_path())?;
        fs::remove_dir(&self.root).context("remove private CRL test socket directory")
    }
}

impl Drop for TestSocketDirectory {
    fn drop(&mut self) {
        if !self.closed {
            if let Err(error) = self.remove_owned_paths() {
                eprintln!("CRL test socket cleanup failed: {error:#}");
            }
        }
    }
}

fn remove_socket_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove private CRL test socket"),
    }
}

#[test]
fn dropping_socket_directory_removes_its_owned_paths() -> Result<()> {
    let directory = TestSocketDirectory::new()?;
    let socket = directory.socket_path();
    let root = directory.root.clone();
    let listener = std::os::unix::net::UnixListener::bind(&socket)?;
    drop(directory);
    assert!(!socket.exists() && !root.exists());
    drop(listener);
    Ok(())
}
