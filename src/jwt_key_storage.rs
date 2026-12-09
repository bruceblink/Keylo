//! Recoverable, single-process persistence for the existing JWT key files.
//!
//! Stage every replacement before changing a live path. Keep originals in
//! protected sibling directories, and record an interruption marker before
//! committing any rename. Startup refuses an unresolved transaction. This
//! is not a distributed transaction or an atomic multi-file rename.

use crate::config::Config;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(crate) struct KeyFileChange<'a> {
    pub path: &'a str,
    pub contents: Option<&'a str>,
    pub private: bool,
}

fn failure(message: &str) -> io::Error {
    io::Error::other(message)
}

fn marker_path(key_id_path: &str) -> PathBuf {
    let mut path = PathBuf::from(key_id_path).into_os_string();
    path.push(".keylo-pending");
    PathBuf::from(path)
}

pub(crate) fn ensure_no_pending(key_id_path: &str) -> io::Result<()> {
    match fs::symlink_metadata(marker_path(key_id_path)) {
        Ok(_) => Err(failure("JWT key persistence requires operator recovery")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        // The deployment must restrict the ACL of the parent key directory.
        fs::create_dir(path)
    }
}

fn create_staged_file(path: &Path, contents: &[u8], private: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn target_path(path: &str) -> io::Result<PathBuf> {
    let path = Path::new(path);
    let name = path
        .file_name()
        .ok_or_else(|| failure("invalid JWT key file path"))?;
    fs::create_dir_all(parent(path))?;
    let target = fs::canonicalize(parent(path))?.join(name);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            Err(failure("JWT key path must be a regular file"))
        }
        Ok(_) => Ok(target),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(target),
        Err(error) => Err(error),
    }
}

fn configured_paths(config: &Config) -> [&str; 7] {
    [
        &config.jwt_private_key_path,
        &config.jwt_public_key_path,
        &config.jwt_key_id_path,
        &config.jwt_passive_private_key_path,
        &config.jwt_passive_public_key_path,
        &config.jwt_passive_key_id_path,
        &config.jwt_passive_key_expires_at_path,
    ]
}

#[derive(Serialize)]
struct RecoveryEntry {
    target: PathBuf,
    staging: PathBuf,
    original_present: bool,
    replacement_present: bool,
}

struct StagedChange {
    recovery: RecoveryEntry,
    original_moved: bool,
    replacement_installed: bool,
}

impl StagedChange {
    fn old(&self) -> PathBuf {
        self.recovery.staging.join("old")
    }

    fn new_file(&self) -> PathBuf {
        self.recovery.staging.join("new")
    }

    fn sync(&self) -> io::Result<()> {
        sync_directory(&self.recovery.staging)?;
        sync_directory(parent(&self.recovery.target))
    }

    fn apply(&mut self) -> io::Result<()> {
        if self.recovery.original_present {
            fs::rename(&self.recovery.target, self.old())?;
            self.original_moved = true;
            self.sync()?;
        }
        if self.recovery.replacement_present {
            fs::rename(self.new_file(), &self.recovery.target)?;
            self.replacement_installed = true;
            self.sync()?;
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        if self.replacement_installed {
            fs::remove_file(&self.recovery.target)?;
            self.replacement_installed = false;
        }
        if self.original_moved {
            fs::rename(self.old(), &self.recovery.target)?;
            self.original_moved = false;
        }
        self.sync()
    }
}

struct StagedSet {
    entries: Vec<StagedChange>,
    retain_for_recovery: bool,
}

impl Drop for StagedSet {
    fn drop(&mut self) {
        if !self.retain_for_recovery {
            for entry in &self.entries {
                if fs::remove_dir_all(&entry.recovery.staging).is_err() {
                    tracing::warn!("JWT key staging directory requires protected cleanup");
                }
            }
        }
    }
}

#[derive(Serialize)]
struct RecoveryManifest<'a> {
    version: u32,
    entries: Vec<&'a RecoveryEntry>,
}

fn create_marker(marker: &Path, staged: &StagedSet) -> io::Result<()> {
    let contents = serde_json::to_vec(&RecoveryManifest {
        version: 1,
        entries: staged.entries.iter().map(|entry| &entry.recovery).collect(),
    })?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Only remove a marker that this call created. A pre-existing marker
    // means another transaction or an interrupted operation must be resolved.
    let mut file = options.open(marker)?;
    let result = file
        .write_all(&contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| sync_directory(parent(marker)));
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(marker);
    }
    result
}

fn clear_marker(marker: &Path) -> io::Result<()> {
    fs::remove_file(marker)?;
    // All live files and their directory entries have already been synced.
    // If deletion itself is not durable, a later boot may conservatively
    // require recovery, but it cannot load a partially committed keyset.
    if sync_directory(parent(marker)).is_err() {
        tracing::warn!("JWT key recovery marker deletion could not be synced");
    }
    Ok(())
}

pub(crate) fn persist(config: &Config, changes: &[KeyFileChange<'_>]) -> Result<(), String> {
    persist_with(config, changes, |_| Ok(())).map_err(|error| error.to_string())
}

fn persist_with(
    config: &Config,
    changes: &[KeyFileChange<'_>],
    mut before_apply: impl FnMut(usize) -> io::Result<()>,
) -> io::Result<()> {
    ensure_no_pending(&config.jwt_key_id_path)?;
    let mut paths = HashSet::new();
    for path in configured_paths(config) {
        let target = target_path(path)?;
        if !paths.insert(target) {
            return Err(failure("JWT key file paths must be distinct"));
        }
    }
    let marker = marker_path(&config.jwt_key_id_path);
    if paths.contains(&target_path(
        marker
            .to_str()
            .ok_or_else(|| failure("invalid JWT recovery marker path"))?,
    )?) {
        return Err(failure(
            "JWT recovery marker overlaps a configured key file",
        ));
    }
    let mut selected = HashSet::new();
    let mut staged = StagedSet {
        entries: Vec::with_capacity(changes.len()),
        retain_for_recovery: false,
    };
    let transaction_id = uuid::Uuid::new_v4().simple().to_string();
    for (index, change) in changes.iter().enumerate() {
        let target = target_path(change.path)?;
        if !paths.contains(&target) || !selected.insert(target.clone()) {
            return Err(failure("invalid or duplicate JWT key change"));
        }
        let original_present = match fs::metadata(&target) {
            Ok(metadata) => {
                if metadata.permissions().readonly() {
                    return Err(failure("JWT key file is read-only"));
                }
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let staging = parent(&target).join(format!(".keylo-rotation-{transaction_id}-{index}"));
        private_directory(&staging)?;
        staged.entries.push(StagedChange {
            recovery: RecoveryEntry {
                target,
                staging,
                original_present,
                replacement_present: change.contents.is_some(),
            },
            original_moved: false,
            replacement_installed: false,
        });
        let entry = staged.entries.last().expect("staging entry was added");
        if let Some(contents) = change.contents {
            create_staged_file(&entry.new_file(), contents.as_bytes(), change.private)?;
        }
        entry.sync()?;
    }

    create_marker(&marker, &staged)?;
    staged.retain_for_recovery = true;
    let applied = (|| {
        for (index, entry) in staged.entries.iter_mut().enumerate() {
            before_apply(index)?;
            entry.apply()?;
        }
        clear_marker(&marker)
    })();
    if let Err(error) = applied {
        let mut restored = true;
        for entry in staged.entries.iter_mut().rev() {
            if entry.restore().is_err() {
                restored = false;
            }
        }
        if restored && clear_marker(&marker).is_ok() {
            staged.retain_for_recovery = false;
            return Err(error);
        }
        // Keep protected original files and the marker. The caller must not
        // publish a new in-memory signer, and startup must fail closed.
        return Err(failure(
            "JWT key persistence incomplete; operator recovery required",
        ));
    }
    staged.retain_for_recovery = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        root: PathBuf,
        config: Config,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "keylo-storage-fixture-{}",
                uuid::Uuid::new_v4().simple()
            ));
            private_directory(&root).unwrap();
            let path = |name: &str| root.join(name).to_str().unwrap().to_string();
            let config = Config {
                jwt_private_key_path: path("private.pem"),
                jwt_public_key_path: path("public.pem"),
                jwt_key_id_path: path("key-id"),
                jwt_passive_private_key_path: path("passive-private.pem"),
                jwt_passive_public_key_path: path("passive-public.pem"),
                jwt_passive_key_id_path: path("passive-key-id"),
                jwt_passive_key_expires_at_path: path("passive-key-expires-at"),
                ..Config::default()
            };
            for (index, path) in configured_paths(&config).iter().enumerate() {
                create_staged_file(Path::new(path), format!("old-{index}").as_bytes(), true)
                    .unwrap();
            }
            Self { root, config }
        }

        fn replacements(&self) -> Vec<KeyFileChange<'_>> {
            configured_paths(&self.config)
                .into_iter()
                .map(|path| KeyFileChange {
                    path,
                    contents: Some("synthetic-new"),
                    private: true,
                })
                .collect()
        }

        fn assert_originals(&self) {
            for (index, path) in configured_paths(&self.config).iter().enumerate() {
                assert!(fs::read(path).unwrap() == format!("old-{index}").as_bytes());
            }
        }

        fn assert_clean(&self) {
            assert_eq!(fs::read_dir(&self.root).unwrap().count(), 7);
            ensure_no_pending(&self.config.jwt_key_id_path).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn staged_keyset_restores_all_originals_after_mid_commit_failure() {
        let fixture = Fixture::new();
        let result = persist_with(&fixture.config, &fixture.replacements(), |index| {
            if index == 3 {
                // The first three target files have actually been replaced.
                assert!(
                    fs::read(&fixture.config.jwt_private_key_path).unwrap() == b"synthetic-new"
                );
                assert!(marker_path(&fixture.config.jwt_key_id_path).is_file());
                return Err(failure("deterministic commit failure"));
            }
            Ok(())
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("deterministic commit failure"));
        fixture.assert_originals();
        fixture.assert_clean();
    }

    #[test]
    fn staged_keyset_restores_absent_files_and_rolls_back_retirement() {
        let fixture = Fixture::new();
        let paths = configured_paths(&fixture.config);
        fs::remove_file(paths[0]).unwrap();
        let changes = [
            KeyFileChange {
                path: paths[0],
                contents: Some("synthetic-new"),
                private: true,
            },
            KeyFileChange {
                path: paths[1],
                contents: None,
                private: false,
            },
            KeyFileChange {
                path: paths[2],
                contents: Some("next"),
                private: false,
            },
        ];
        assert!(persist_with(&fixture.config, &changes, |index| {
            if index == 2 {
                assert!(Path::new(paths[0]).is_file());
                assert!(!Path::new(paths[1]).exists());
                return Err(failure("deterministic commit failure"));
            }
            Ok(())
        })
        .is_err());
        assert!(!Path::new(paths[0]).exists());
        assert!(fs::read(paths[1]).unwrap() == b"old-1");
        assert!(fs::read(paths[2]).unwrap() == b"old-2");
        assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 6);
        ensure_no_pending(&fixture.config.jwt_key_id_path).unwrap();
    }

    #[test]
    fn preflight_rejects_alias_and_existing_marker_without_mutating_files() {
        let mut fixture = Fixture::new();
        let original_path = fixture.config.jwt_public_key_path.clone();
        fixture.config.jwt_public_key_path = fixture.config.jwt_private_key_path.clone();
        assert!(persist(&fixture.config, &fixture.replacements()).is_err());
        fixture.config.jwt_public_key_path = original_path;
        fixture.assert_originals();
        let marker = marker_path(&fixture.config.jwt_key_id_path);
        create_staged_file(&marker, b"synthetic interrupted transaction", true).unwrap();
        assert!(persist(&fixture.config, &fixture.replacements()).is_err());
        assert!(ensure_no_pending(&fixture.config.jwt_key_id_path).is_err());
        fixture.assert_originals();
        assert!(fs::read(&marker).unwrap() == b"synthetic interrupted transaction");
        fs::remove_file(marker).unwrap();
        fixture.assert_clean();
    }

    #[test]
    fn failed_restore_preserves_marker_and_protected_backup() {
        let fixture = Fixture::new();
        let result = persist_with(&fixture.config, &fixture.replacements(), |index| {
            if index == 1 {
                // Inject a filesystem obstruction after the first real rename.
                fs::remove_file(&fixture.config.jwt_private_key_path)?;
                fs::create_dir(&fixture.config.jwt_private_key_path)?;
                return Err(failure("deterministic restore obstruction"));
            }
            Ok(())
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("operator recovery required"));
        assert!(ensure_no_pending(&fixture.config.jwt_key_id_path).is_err());
        let marker = fs::read(marker_path(&fixture.config.jwt_key_id_path)).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&marker).unwrap();
        let staging = PathBuf::from(manifest["entries"][0]["staging"].as_str().unwrap());
        assert!(fs::read(staging.join("old")).unwrap() == b"old-0");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&staging).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(staging.join("old"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(persist(&fixture.config, &fixture.replacements()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_only_key_path_is_rejected_before_commit() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        fs::set_permissions(
            &fixture.config.jwt_key_id_path,
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        assert!(persist(&fixture.config, &fixture.replacements()).is_err());
        fixture.assert_originals();
        fixture.assert_clean();
        assert_eq!(
            fs::metadata(&fixture.config.jwt_key_id_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
    }

    #[test]
    fn successful_commit_and_retirement_remove_transaction_artifacts() {
        let fixture = Fixture::new();
        persist(&fixture.config, &fixture.replacements()).unwrap();
        for path in configured_paths(&fixture.config) {
            assert!(fs::read(path).unwrap() == b"synthetic-new");
        }
        fixture.assert_clean();
        let changes = configured_paths(&fixture.config)[3..]
            .iter()
            .map(|path| KeyFileChange {
                path,
                contents: None,
                private: true,
            })
            .collect::<Vec<_>>();
        persist(&fixture.config, &changes).unwrap();
        for path in &configured_paths(&fixture.config)[3..] {
            assert!(!Path::new(path).exists());
        }
        ensure_no_pending(&fixture.config.jwt_key_id_path).unwrap();
        assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 3);
    }
}
